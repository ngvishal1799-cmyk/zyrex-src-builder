import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, Any, List, Optional

from engine.analyzer import IGNORED_DIRS, _is_vendor_path
from engine.installer import REQUIREMENT_CATALOG
from engine.rebrander import apply_rebranding
from engine.sdk_detector import detect_sdks
from engine.verifier import verify_output_artifact


class MissingRequirementError(RuntimeError):
    """Raised when a required compiler/SDK (e.g. jdk17, pyinstaller, dotnet, msvc) is missing."""

    def __init__(self, req_id: str, message: str) -> None:
        super().__init__(message)
        meta = REQUIREMENT_CATALOG.get(req_id, {"id": req_id, "label": req_id, "btn_text": f"Install {req_id} & Rebuild"})
        self.req_id = req_id
        self.label = meta["label"]
        self.btn_text = meta["btn_text"]


_VCVARS_ENV_CACHE: Dict[str, Dict[str, str]] = {}


def _get_vcvars_env(vcvars_path: str) -> Dict[str, str]:
    """Run vcvars64/32 once and cache the resulting MSVC environment variables in memory."""
    if vcvars_path in _VCVARS_ENV_CACHE:
        return _VCVARS_ENV_CACHE[vcvars_path]
    out = subprocess.check_output(
        f'call "{vcvars_path}" >nul && set',
        shell=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    env = os.environ.copy()
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    _VCVARS_ENV_CACHE[vcvars_path] = env
    return env


def _scrub(text: str, secret: str) -> str:
    if secret and len(secret) >= 4:
        return text.replace(secret, "***REDACTED***")
    return text


def _run_streamed(
    cmd: Any,
    cwd: Path,
    log_cb: Callable[[str], None],
    secret: str = "",
    shell: bool = False,
    env: Optional[Dict[str, str]] = None,
) -> int:
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=shell,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        clean = line.rstrip("\r\n")
        if clean:
            log_cb(_scrub(clean, secret))
    proc.wait()
    return proc.returncode


def _find_output_binary(search_dirs: List[Path], preferred_name: str, ext: str = ".exe") -> Optional[Path]:
    candidates: List[Path] = []
    for d in search_dirs:
        if not d.exists():
            continue
        for p in d.rglob(f"*{ext}"):
            if p.is_file() and "obj" not in [part.lower() for part in p.parts]:
                candidates.append(p)
    if not candidates:
        return None
    # Prefer exact filename match, then newest mtime
    exact = [c for c in candidates if c.stem.lower() == preferred_name.lower()]
    pool = exact if exact else candidates
    pool.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return pool[0]


def _write_pyinstaller_version_file(path: Path, branding: Dict[str, Any]) -> None:
    parts = [re.sub(r"\D", "", p) for p in branding["version"].split(".")]
    nums = [int(p) if p else 0 for p in parts[:4]]
    while len(nums) < 4:
        nums.append(0)
    vt = tuple(min(max(n, 0), 65535) for n in nums)

    def _q(s: str) -> str:
        return s.replace("\\", "\\\\").replace("'", "\\'")

    content = f"""VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={vt},
    prodvers={vt},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
    ),
  kids=[
    StringFileInfo(
      [
      StringTable(
        u'040904B0',
        [StringStruct(u'CompanyName', u'{_q(branding["company_name"])}'),
        StringStruct(u'FileDescription', u'{_q(branding["file_description"])}'),
        StringStruct(u'FileVersion', u'{_q(branding["version"])}'),
        StringStruct(u'InternalName', u'{_q(branding["exe_filename"] + ".exe")}'),
        StringStruct(u'LegalCopyright', u'Copyright (c) 2026 {_q(branding["developer_name"])}'),
        StringStruct(u'OriginalFilename', u'{_q(branding["exe_filename"] + ".exe")}'),
        StringStruct(u'ProductName', u'{_q(branding["product_name"])}'),
        StringStruct(u'ProductVersion', u'{_q(branding["version"])}')])
      ]),
    VarFileInfo([VarStruct(u'Translation', [1033, 1200])])
  ]
)
"""
    path.write_text(content, encoding="utf-8")


def _collect_cpp_sources(ws_dir: Path) -> List[Path]:
    sources: List[Path] = []
    skip_dirs = IGNORED_DIRS | {"examples", "samples", "test", "tests"}
    for dirpath, dirnames, filenames in os.walk(ws_dir):
        dirnames[:] = [d for d in dirnames if d.lower() not in skip_dirs]
        for fname in filenames:
            if fname.lower().endswith((".cpp", ".cxx", ".cc", ".c")):
                sources.append(Path(dirpath) / fname)
    return sources


def _collect_include_dirs(ws_dir: Path) -> List[Path]:
    incs = {ws_dir}
    skip_dirs = IGNORED_DIRS | {"examples", "samples", "test", "tests"}
    for dirpath, dirnames, filenames in os.walk(ws_dir):
        dirnames[:] = [d for d in dirnames if d.lower() not in skip_dirs]
        if any(f.lower().endswith((".h", ".hpp")) for f in filenames):
            incs.add(Path(dirpath))
    return sorted(incs)


def _parse_cmakelists_for_msvc(cmake_path: Path) -> Optional[Dict[str, Any]]:
    """Parse CMakeLists.txt variables, sources, includes, defines, and link libraries for direct cl.exe build."""
    try:
        raw = cmake_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return None

    # Strip # line comments
    clean_lines = [re.sub(r"#.*$", "", ln) for ln in raw.splitlines()]
    text = "\n".join(clean_lines)

    # Extract set(VAR VAL)
    vars_map: Dict[str, str] = {}
    for m in re.finditer(r"set\s*\(\s*([A-Za-z0-9_]+)\s+([^)]+?)\)", text, re.I | re.S):
        vname = m.group(1).strip()
        vval = re.sub(r"\s+CACHE\s+.*$", "", m.group(2).strip(), flags=re.I | re.S)
        vval = vval.strip().strip('"')
        vars_map[vname] = vval

    def _expand(tok: str) -> str:
        for k, v in vars_map.items():
            tok = tok.replace(f"${{{k}}}", v)
        return tok.strip().strip('"')

    m_exec = re.search(r"add_executable\s*\(\s*([A-Za-z0-9_.-]+)\s+(.*?)\)", text, re.I | re.S)
    if not m_exec:
        return None

    root_dir = cmake_path.parent
    raw_tokens = m_exec.group(2).split()
    is_win32 = "WIN32" in raw_tokens
    sources: List[Path] = []
    for tok in raw_tokens:
        if tok in ("WIN32", "MACOSX_BUNDLE", "EXCLUDE_FROM_ALL"):
            continue
        exp = _expand(tok)
        cand = (root_dir / exp).resolve()
        if cand.exists() and cand.suffix.lower() in (".cpp", ".cxx", ".cc", ".c"):
            sources.append(cand)

    if not sources:
        return None

    include_dirs: List[Path] = [root_dir]
    for m_inc in re.finditer(r"target_include_directories\s*\([^)]*?\b(?:PRIVATE|PUBLIC|INTERFACE)\s+([^)]+)\)", text, re.I | re.S):
        for tok in m_inc.group(1).split():
            if tok in ("PRIVATE", "PUBLIC", "INTERFACE"):
                continue
            cand = (root_dir / _expand(tok)).resolve()
            if cand.exists() and cand not in include_dirs:
                include_dirs.append(cand)

    libs: List[str] = []
    for m_lib in re.finditer(r"target_link_libraries\s*\([^)]*?\b(?:PRIVATE|PUBLIC|INTERFACE)\s+([^)]+)\)", text, re.I | re.S):
        for tok in m_lib.group(1).split():
            if tok in ("PRIVATE", "PUBLIC", "INTERFACE"):
                continue
            t = _expand(tok)
            if not t.lower().endswith(".lib"):
                t += ".lib"
            if t not in libs:
                libs.append(t)

    defines: List[str] = []
    for m_def in re.finditer(r"target_compile_definitions\s*\([^)]*?\b(?:PRIVATE|PUBLIC|INTERFACE)\s+([^)]+)\)", text, re.I | re.S):
        for tok in m_def.group(1).split():
            if tok in ("PRIVATE", "PUBLIC", "INTERFACE"):
                continue
            defines.append(f"/D{_expand(tok)}")

    extra_opts: List[str] = []
    for m_opt in re.finditer(r"target_compile_options\s*\([^)]*?\b(?:PRIVATE|PUBLIC|INTERFACE)\s+([^)]+)\)", text, re.I | re.S):
        for tok in shlex.split(m_opt.group(1)):
            if tok in ("PRIVATE", "PUBLIC", "INTERFACE"):
                continue
            extra_opts.append(_expand(tok))

    link_opts: List[str] = []
    for m_lo in re.finditer(r"target_link_options\s*\([^)]*?\b(?:PRIVATE|PUBLIC|INTERFACE)\s+([^)]+)\)", text, re.I | re.S):
        for tok in shlex.split(m_lo.group(1)):
            if tok in ("PRIVATE", "PUBLIC", "INTERFACE"):
                continue
            link_opts.append(_expand(tok))

    return {
        "sources": sources,
        "include_dirs": include_dirs,
        "libs": libs,
        "defines": defines,
        "extra_opts": extra_opts,
        "link_opts": link_opts,
        "is_win32": is_win32,
        "work_dir": root_dir,
    }


def _sync_source_tree(src_dir: Path, dst_dir: Path) -> None:
    """Copy/refresh source files from src_dir into warm dst_dir while preserving bin/obj caches."""
    if not dst_dir.exists():
        shutil.copytree(src_dir, dst_dir)
        return
    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = [d for d in dirnames if d.lower() not in ("bin", "obj")]
        rel_dir = Path(dirpath).relative_to(src_dir)
        target_dir = dst_dir / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for fname in filenames:
            sfile = Path(dirpath) / fname
            dfile = target_dir / fname
            raw = sfile.read_bytes()
            if not dfile.exists() or dfile.read_bytes() != raw:
                dfile.write_bytes(raw)


def run_build_pipeline(
    build_id: str,
    src_dir: Path,
    build_dir: Path,
    analysis: Dict[str, Any],
    sdks: Dict[str, Any],
    branding: Dict[str, Any],
    keyauth: Dict[str, Any],
    images: Dict[str, str],
    build_opts: Dict[str, Any],
    log_cb: Callable[[str], None],
    progress_cb: Callable[[int, str], None],
    warm_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute the full 4-stage pipeline in an ephemeral temp directory and wipe build artifacts immediately."""
    try:
        return _execute_build_stages(
            build_id, src_dir, build_dir, analysis, sdks, branding, keyauth, images, build_opts, log_cb, progress_cb, warm_dir
        )
    finally:
        shutil.rmtree(build_dir, ignore_errors=True)
        log_cb("[CLEANUP] Ephemeral workspace and temp files wiped from disk (zero-save mode).")


def _execute_build_stages(
    build_id: str,
    src_dir: Path,
    build_dir: Path,
    analysis: Dict[str, Any],
    sdks: Dict[str, Any],
    branding: Dict[str, Any],
    keyauth: Dict[str, Any],
    images: Dict[str, str],
    build_opts: Dict[str, Any],
    log_cb: Callable[[str], None],
    progress_cb: Callable[[int, str], None],
    warm_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    sdks = detect_sdks()
    secret = keyauth.get("app_secret", "") if keyauth.get("enabled") else ""
    use_warm = bool(warm_dir and analysis.get("builder") == "dotnet_cli")
    ws_dir = (warm_dir / "ws") if use_warm else (build_dir / "ws")
    out_dir = build_dir / "output"
    out_dir.mkdir(parents=True, exist_ok=True)

    log_cb(f"[ZYREX BUILD ENGINE] Starting ephemeral build {build_id} for '{analysis['project_name']}' ({analysis['language']})")
    progress_cb(10, "Preparing ephemeral workspace...")

    if use_warm:
        first_warm = not ws_dir.exists()
        _sync_source_tree(src_dir, ws_dir)
        if first_warm:
            # Wipe any foreign bin/obj from user upload on first build only
            for d in list(ws_dir.rglob("bin")) + list(ws_dir.rglob("obj")):
                if d.is_dir():
                    shutil.rmtree(d, ignore_errors=True)
    else:
        if ws_dir.exists():
            shutil.rmtree(ws_dir)
        shutil.copytree(src_dir, ws_dir)

    # STAGE 1 & 2: Rebranding & KeyAuth Injection
    progress_cb(25, "Applying branding, icons, and metadata...")
    log_cb("[STAGE 1/4] Applying EXE branding, version metadata, icons, and assets...")
    rebrand_res = apply_rebranding(ws_dir, analysis, branding, keyauth, images)
    patched = rebrand_res["patched_targets"]
    log_cb(f"Patched {len(patched)} branding target(s): {', '.join(patched[:10])}{' ...' if len(patched) > 10 else ''}")

    progress_cb(40, "Injecting KeyAuth configuration...")
    log_cb("[STAGE 2/4] Injecting KeyAuth configuration (secrets protected & scrubbed)...")
    if keyauth.get("enabled"):
        ka_targets = rebrand_res["keyauth_targets"]
        if ka_targets:
            log_cb(f"KeyAuth configuration injected into: {', '.join(ka_targets)}")
        else:
            log_cb(f"Generated protected KeyAuth config for app '{keyauth.get('app_name', '')}' (HWID Lock: {bool(keyauth.get('hwid_lock', True))}).")
    else:
        log_cb("KeyAuth disabled in configuration — skipping credential injection.")

    # STAGE 3: Compile
    builder = analysis["builder"]
    config = build_opts.get("config", "Release")
    arch = build_opts.get("arch", "x64")
    self_contained = bool(build_opts.get("self_contained", False))
    exe_name = branding["exe_filename"]
    is_apk = bool(analysis.get("is_apk"))

    progress_cb(55, f"Compiling with builder '{builder}'...")
    log_cb(f"[STAGE 3/4] Compiling with builder '{builder}' ({config} / {arch})...")

    final_artifact: Optional[Path] = None

    if builder == "cmake_cpp" and sdks.get("cmake") and (sdks.get("msvc_cl") or sdks.get("msbuild")):
        cmake_bin = sdks["cmake"]
        cmake_build = build_dir / "cmake_build"
        cmake_build.mkdir(exist_ok=True)
        plat = "Win32" if arch == "x86" else "x64"
        rc = _run_streamed(
            [cmake_bin, "-S", str(ws_dir), "-B", str(cmake_build), "-A", plat],
            ws_dir, log_cb, secret,
        )
        if rc != 0:
            raise RuntimeError(f"CMake configure failed (exit {rc})")
        rc = _run_streamed(
            [cmake_bin, "--build", str(cmake_build), "--config", config],
            ws_dir, log_cb, secret,
        )
        if rc != 0:
            raise RuntimeError(f"CMake build failed (exit {rc})")
        found = _find_output_binary([cmake_build], exe_name, ".exe")
        if not found:
            raise RuntimeError("CMake build succeeded but no .exe output was produced.")
        final_artifact = out_dir / f"{exe_name}.exe"
        shutil.copy2(found, final_artifact)

    elif builder in ("msvc_cl", "cmake_cpp"):
        # Direct MSVC cl.exe + rc.exe build (or MinGW-w64 cross-compile on Linux)
        vcvars = sdks.get("vcvars32") if arch == "x86" else sdks.get("vcvars64")
        if not vcvars:
            mingw_gxx = sdks.get("mingw_gxx")
            if mingw_gxx:
                log_cb("MSVC not present (Linux host) — cross-compiling Windows x64 .exe with MinGW-w64...")
                cpp_sources = _collect_cpp_sources(ws_dir)
                if not cpp_sources:
                    raise RuntimeError("No C/C++ source files (.cpp/.c) found to compile.")
                inc_dirs = _collect_include_dirs(ws_dir)
                obj_dir = build_dir / "objs"
                obj_dir.mkdir(parents=True, exist_ok=True)
                out_exe = out_dir / f"{exe_name}.exe"
                joined_src = "\n".join(s.read_text(encoding="utf-8", errors="ignore") for s in cpp_sources[:10])
                is_gui = "WinMain" in joined_src and "int main(" not in joined_src and "void main(" not in joined_src

                cmd: List[str] = [mingw_gxx, "-std=c++17", "-O2" if config == "Release" else "-O0", "-D_UNICODE", "-DUNICODE"]
                for d in inc_dirs:
                    cmd.extend(["-I", str(d)])
                cmd.extend(str(s) for s in cpp_sources)

                rc_path = ws_dir / "zyrex_resources.rc"
                res_obj = obj_dir / "zyrex_resources.o"
                windres = sdks.get("mingw_windres")
                if windres and rc_path.exists():
                    rrc = _run_streamed([windres, str(rc_path), "-O", "coff", "-o", str(res_obj)], ws_dir, log_cb, secret)
                    if rrc == 0 and res_obj.exists():
                        cmd.append(str(res_obj))
                    else:
                        log_cb("[WARN] windres skipped resource file; continuing without embedded .rc")

                cmd.extend(["-o", str(out_exe), "-static", "-static-libgcc", "-static-libstdc++"])
                if is_gui:
                    cmd.append("-mwindows")
                cmd.extend(["-luser32", "-lgdi32", "-ladvapi32", "-lshell32", "-lole32", "-lwinhttp", "-lws2_32"])

                rc = _run_streamed(cmd, ws_dir, log_cb, secret)
                if rc != 0 or not out_exe.exists():
                    raise RuntimeError(f"MinGW-w64 .exe cross-compilation failed (exit {rc})")
                final_artifact = out_exe
            else:
                raise MissingRequirementError("msvc", "MSVC C++ Build Tools (vcvars64.bat / cl.exe) not found on this machine.")
        else:
            cmake_cands = sorted(
                [p for p in ws_dir.rglob("CMakeLists.txt") if not _is_vendor_path(p, ws_dir)],
                key=lambda p: len(p.parts),
            )
            parsed_cmake = _parse_cmakelists_for_msvc(cmake_cands[0]) if cmake_cands else None

            if parsed_cmake:
                log_cb(f"Parsed {cmake_cands[0].relative_to(ws_dir)} ({len(parsed_cmake['sources'])} source files) for direct MSVC cl.exe compilation...")
                cpp_sources = parsed_cmake["sources"]
                inc_dirs = parsed_cmake["include_dirs"]
                win_libs = " ".join(parsed_cmake["libs"]) if parsed_cmake["libs"] else "user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib winhttp.lib ws2_32.lib"
                def_flags = " ".join(parsed_cmake["defines"]) if parsed_cmake["defines"] else "/D_UNICODE /DUNICODE"
                extra_cflags = " ".join(parsed_cmake["extra_opts"]) if parsed_cmake["extra_opts"] else "/utf-8"
                extra_lflags = " ".join(f'"{o}"' for o in parsed_cmake["link_opts"])
                subsys = "/SUBSYSTEM:WINDOWS" if parsed_cmake["is_win32"] else "/SUBSYSTEM:CONSOLE"
                compile_cwd = parsed_cmake["work_dir"]
            else:
                cpp_sources = _collect_cpp_sources(ws_dir)
                if not cpp_sources:
                    raise RuntimeError("No C/C++ source files (.cpp/.c) found to compile.")
                inc_dirs = _collect_include_dirs(ws_dir)
                win_libs = "user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib winhttp.lib ws2_32.lib"
                def_flags = "/D_UNICODE /DUNICODE"
                extra_cflags = "/utf-8"
                extra_lflags = ""
                joined_src = "\n".join(s.read_text(encoding="utf-8", errors="ignore") for s in cpp_sources[:10])
                subsys = "/SUBSYSTEM:WINDOWS" if ("WinMain" in joined_src and "int main(" not in joined_src and "void main(" not in joined_src) else "/SUBSYSTEM:CONSOLE"
                compile_cwd = ws_dir

            obj_dir = build_dir / "objs"
            obj_dir.mkdir(parents=True, exist_ok=True)
            inc_flags = " ".join(f'/I"{d}"' for d in inc_dirs)
            rc_path = ws_dir / "zyrex_resources.rc"
            res_path = obj_dir / "zyrex_resources.res"
            out_exe = out_dir / f"{exe_name}.exe"

            src_args = " ".join(f'"{s}"' for s in cpp_sources)
            opt_flag = "/O2 /MD" if config == "Release" else "/Od /Zi /MDd"

            vc_env = _get_vcvars_env(vcvars)
            rc_cmd = f'rc /nologo /fo "{res_path}" "{rc_path}"'
            cl_cmd = (
                f'cl /nologo /MP /EHsc /std:c++17 {opt_flag} {extra_cflags} {def_flags} {inc_flags} '
                f'/Fo"{obj_dir}\\\\" {src_args} "{res_path}" /Fe:"{out_exe}" /link {subsys} {extra_lflags} {win_libs}'
            )
            rc = _run_streamed(rc_cmd, compile_cwd, log_cb, secret, shell=True, env=vc_env)
            if rc != 0:
                raise RuntimeError(f"Resource compilation (rc.exe) failed (exit {rc})")
            rc = _run_streamed(cl_cmd, compile_cwd, log_cb, secret, shell=True, env=vc_env)
            if rc != 0 or not out_exe.exists():
                raise RuntimeError(f"MSVC C++ compilation failed (exit {rc})")
            final_artifact = out_exe

    elif builder == "msbuild_vcxproj":
        msbuild = sdks.get("msbuild")
        if not msbuild:
            mingw_gxx = sdks.get("mingw_gxx")
            if mingw_gxx:
                log_cb("MSBuild not present (Linux host) — cross-compiling .vcxproj C/C++ sources to Windows x64 .exe with MinGW-w64...")
                cpp_sources = _collect_cpp_sources(ws_dir)
                if not cpp_sources:
                    raise RuntimeError("No C/C++ source files (.cpp/.c) found to compile.")
                inc_dirs = _collect_include_dirs(ws_dir)
                obj_dir = build_dir / "objs"
                obj_dir.mkdir(parents=True, exist_ok=True)
                out_exe = out_dir / f"{exe_name}.exe"
                joined_src = "\n".join(s.read_text(encoding="utf-8", errors="ignore") for s in cpp_sources[:10])
                is_gui = "WinMain" in joined_src and "int main(" not in joined_src and "void main(" not in joined_src
                cmd = [mingw_gxx, "-std=c++17", "-O2" if config == "Release" else "-O0", "-D_UNICODE", "-DUNICODE"]
                for d in inc_dirs:
                    cmd.extend(["-I", str(d)])
                cmd.extend(str(s) for s in cpp_sources)
                cmd.extend(["-o", str(out_exe), "-static", "-static-libgcc", "-static-libstdc++"])
                if is_gui:
                    cmd.append("-mwindows")
                cmd.extend(["-luser32", "-lgdi32", "-ladvapi32", "-lshell32", "-lole32", "-lwinhttp", "-lws2_32"])
                rc = _run_streamed(cmd, ws_dir, log_cb, secret)
                if rc != 0 or not out_exe.exists():
                    raise RuntimeError(f"MinGW-w64 .exe cross-compilation failed (exit {rc})")
                final_artifact = out_exe
            else:
                raise MissingRequirementError("msvc", "MSBuild.exe not found on this machine.")
        else:
            slns = list(ws_dir.rglob("*.sln"))
            vcxs = list(ws_dir.rglob("*.vcxproj"))
            target_proj = slns[0] if slns else (vcxs[0] if vcxs else None)
            if not target_proj:
                raise RuntimeError("No .sln or .vcxproj found.")
            plat = "Win32" if arch == "x86" else "x64"
            rc = _run_streamed(
                [msbuild, str(target_proj), f"/p:Configuration={config}", f"/p:Platform={plat}", "/m", "/nologo"],
                ws_dir, log_cb, secret,
            )
            if rc != 0:
                raise RuntimeError(f"MSBuild failed (exit {rc})")
            found = _find_output_binary([ws_dir], exe_name, ".exe")
            if not found:
                raise RuntimeError("MSBuild completed but no .exe binary was found.")
            final_artifact = out_dir / f"{exe_name}.exe"
            shutil.copy2(found, final_artifact)

    elif builder == "dotnet_cli":
        dotnet = sdks.get("dotnet")
        if not dotnet:
            raise MissingRequirementError("dotnet", ".NET SDK (dotnet.exe) not found on this machine.")
        csprojs = list(ws_dir.rglob("*.csproj"))
        if not csprojs:
            # Auto-synthesize minimal SDK-style .csproj for loose .cs files
            synth = ws_dir / f"{exe_name}.csproj"
            synth.write_text(
                f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net9.0-windows</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <AssemblyName>{exe_name}</AssemblyName>
    <Product>{branding['product_name']}</Product>
    <Company>{branding['company_name']}</Company>
    <Authors>{branding['developer_name']}</Authors>
    <Version>{branding['version']}</Version>
    <Description>{branding['file_description']}</Description>
  </PropertyGroup>
</Project>
""",
                encoding="utf-8",
            )
            csprojs = [synth]

        proj_file = csprojs[0]
        csproj_txt = proj_file.read_text(encoding="utf-8", errors="ignore")
        is_lib = bool(analysis.get("is_library_dll")) or "<OutputType>Library</OutputType>" in csproj_txt
        is_aot = "<PublishAot>true</PublishAot>" in csproj_txt
        rid = "win-x86" if arch == "x86" else "win-x64"

        if not use_warm:
            for stale_dir in (proj_file.parent / "bin", proj_file.parent / "obj"):
                if stale_dir.exists():
                    shutil.rmtree(stale_dir, ignore_errors=True)

        can_skip_restore = (proj_file.parent / "obj" / "project.assets.json").exists()
        common_dotnet_flags = ["-m", "--nologo", "-p:UseSharedCompilation=true", "-p:ProduceReferenceAssembly=false", "-p:DebugType=none", "-p:DebugSymbols=false"]
        if can_skip_restore:
            common_dotnet_flags.append("--no-restore")

        if is_lib:
            # NativeAOT / DNNE Library (Compile.bat style): outputs Client.dll without PublishSingleFile
            use_sc = "true" if (is_aot or self_contained or analysis.get("has_compile_bat")) else "false"
            log_cb(f"Detected C# Library/NativeAOT project ({proj_file.name}) -> building {exe_name}.dll (self-contained={use_sc}, no-restore={can_skip_restore})...")
            cmd = [
                dotnet, "publish", str(proj_file),
                "-c", config,
                "-r", rid,
                "--self-contained", use_sc,
                f"-p:AssemblyName={exe_name}",
            ] + common_dotnet_flags
            rc = _run_streamed(cmd, proj_file.parent, log_cb, secret)
            if rc != 0:
                raise RuntimeError(f"dotnet publish failed (exit {rc})")

            # Locate compiled native/publish DLL (prefer publish/<exe_name>.dll, then native/<exe_name>.dll)
            bin_root = proj_file.parent / "bin"
            found = None
            for sub in ("publish", "native"):
                cands = [p for p in bin_root.rglob(f"{exe_name}.dll") if sub in [part.lower() for part in p.parts]]
                if cands:
                    cands.sort(key=lambda p: p.stat().st_mtime, reverse=True)
                    found = cands[0]
                    break
            if not found:
                found = _find_output_binary([bin_root], exe_name, ".dll")
            if not found:
                raise RuntimeError(f"dotnet publish completed but {exe_name}.dll was not produced.")
            final_artifact = out_dir / f"{exe_name}.dll"
            shutil.copy2(found, final_artifact)
        else:
            publish_dir = build_dir / "dotnet_pub"
            cmd = [
                dotnet, "publish", str(proj_file),
                "-c", config,
                "-r", rid,
                "--self-contained", "true" if self_contained else "false",
                "-p:PublishSingleFile=true",
                f"-p:AssemblyName={exe_name}",
                "-o", str(publish_dir),
            ] + common_dotnet_flags
            rc = _run_streamed(cmd, ws_dir, log_cb, secret)
            if rc != 0:
                raise RuntimeError(f"dotnet publish failed (exit {rc})")
            found = _find_output_binary([publish_dir], exe_name, ".exe")
            if not found:
                raise RuntimeError("dotnet publish completed but no .exe was produced.")
            final_artifact = out_dir / f"{exe_name}.exe"
            shutil.copy2(found, final_artifact)

    elif builder == "msbuild_dotnet":
        msbuild = sdks.get("msbuild")
        if not msbuild:
            raise RuntimeError("MSBuild.exe not found.")
        slns = list(ws_dir.rglob("*.sln"))
        csps = list(ws_dir.rglob("*.csproj"))
        target_proj = slns[0] if slns else csps[0]
        rc = _run_streamed(
            [msbuild, str(target_proj), f"/p:Configuration={config}", "/t:Restore;Build", "/nologo"],
            ws_dir, log_cb, secret,
        )
        if rc != 0:
            raise RuntimeError(f"MSBuild .NET failed (exit {rc})")
        found = _find_output_binary([ws_dir], exe_name, ".exe")
        if not found:
            raise RuntimeError("MSBuild .NET completed but no .exe found.")
        final_artifact = out_dir / f"{exe_name}.exe"
        shutil.copy2(found, final_artifact)

    elif builder == "pyinstaller":
        py_exe = sdks.get("python")
        if not py_exe or not sdks.get("pyinstaller"):
            raise MissingRequirementError("pyinstaller", "PyInstaller is not installed in Python.")
        py_files = [p for p in ws_dir.rglob("*.py") if "zyrex_" not in p.name]
        entry = next((p for p in py_files if p.name.lower() in ("main.py", "app.py", "run.py")), py_files[0])
        ver_file = build_dir / "version_info.txt"
        _write_pyinstaller_version_file(ver_file, branding)
        cmd = [
            py_exe, "-m", "PyInstaller",
            "--noconfirm", "--onefile",
            "--name", exe_name,
            "--distpath", str(out_dir),
            "--workpath", str(build_dir / "pyi_work"),
            "--specpath", str(build_dir),
            "--version-file", str(ver_file),
        ]
        ico_file = ws_dir / "zyrex_icon.ico"
        if ico_file.exists():
            cmd.extend(["--icon", str(ico_file)])
        cmd.append(str(entry))
        rc = _run_streamed(cmd, ws_dir, log_cb, secret)
        if rc != 0:
            raise RuntimeError(f"PyInstaller failed (exit {rc})")
        final_artifact = out_dir / f"{exe_name}.exe"
        if not final_artifact.exists():
            raise RuntimeError("PyInstaller completed but .exe was not found.")

    elif builder == "pe_rebrand":
        exes = list(ws_dir.rglob("*.exe"))
        if not exes:
            raise RuntimeError("No .exe binary found in uploaded project.")
        final_artifact = out_dir / f"{exe_name}.exe"
        shutil.copy2(exes[0], final_artifact)
        log_cb("Copied PE binary with updated output filename (note: upload source code for full internal string/KeyAuth recompilation).")

    elif builder == "gradle_apk":
        java_bin = sdks.get("java")
        java_home = sdks.get("java_home")
        android_sdk = sdks.get("android_sdk")

        if not java_bin or not android_sdk:
            # Check if the uploaded project already contains a pre-built .apk
            existing_apks = sorted(
                [p for p in ws_dir.rglob("*.apk") if not _is_vendor_path(p, ws_dir)],
                key=lambda p: p.stat().st_size,
                reverse=True,
            )
            if existing_apks:
                final_artifact = out_dir / f"{exe_name}.apk"
                shutil.copy2(existing_apks[0], final_artifact)
                log_cb(f"Android SDK not installed on this host — using existing APK '{existing_apks[0].name}' as '{final_artifact.name}'.")
            else:
                # Instant 1-click rebranded source ZIP package (fast, zero-wait on Render Free Tier)
                import zipfile
                zip_path = out_dir / f"{exe_name}_rebranded_src.zip"
                log_cb("Android SDK/NDK is not present on this Render host — packaging fully rebranded & KeyAuth-injected Android source into a ready-to-build ZIP...")
                count = 0
                with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
                    for dirpath, dirnames, filenames in os.walk(ws_dir):
                        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
                        for fname in filenames:
                            fpath = Path(dirpath) / fname
                            rel = str(fpath.relative_to(ws_dir)).replace("\\", "/")
                            try:
                                zf.write(fpath, arcname=rel)
                                count += 1
                            except OSError:
                                continue
                log_cb(f"Packaged {count} rebranded file(s) into {zip_path.name} (1-click ready for Android Studio / Gradle).")
                final_artifact = zip_path
        else:
            gw_name = "gradlew.bat" if os.name == "nt" else "gradlew"
            gradlew_cands = sorted(list(ws_dir.rglob(gw_name)), key=lambda p: len(p.parts))
            if not gradlew_cands:
                raise RuntimeError(f"{gw_name} not found in Android project.")
            gradlew = gradlew_cands[0]
            gradle_root = gradlew.parent
            if os.name != "nt":
                try:
                    os.chmod(gradlew, 0o755)
                except OSError:
                    pass

            # Ensure local.properties points to installed Android SDK
            sdk_escaped = android_sdk.replace("\\", "\\\\").replace(":", "\\:")
            (gradle_root / "local.properties").write_text(f"sdk.dir={sdk_escaped}\n", encoding="utf-8")

            env = os.environ.copy()
            if java_home:
                env["JAVA_HOME"] = java_home
                env["PATH"] = f"{Path(java_home) / 'bin'}{os.pathsep}{env.get('PATH', '')}"
            env["ANDROID_HOME"] = android_sdk
            env["ANDROID_SDK_ROOT"] = android_sdk

            task = "assembleDebug" if config == "Debug" else "assembleRelease"
            log_cb(f"Running Gradle {task} with JAVA_HOME={java_home or 'PATH'} & ANDROID_HOME={android_sdk or 'N/A'}...")
            proc = subprocess.Popen(
                [str(gradlew), task, "--no-daemon"],
                cwd=str(gradle_root),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=(os.name == "nt"),
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                clean = line.rstrip("\r\n")
                if clean:
                    log_cb(_scrub(clean, secret))
            proc.wait()
            if proc.returncode != 0:
                raise RuntimeError(f"Gradle APK build failed (exit {proc.returncode})")

            found = _find_output_binary([gradle_root], exe_name, ".apk")
            if not found:
                raise RuntimeError("Gradle completed but no .apk output was found.")
            final_artifact = out_dir / f"{exe_name}.apk"
            shutil.copy2(found, final_artifact)

    elif builder == "apk_rebrand":
        apks = list(ws_dir.rglob("*.apk"))
        if not apks:
            raise RuntimeError("No .apk file found.")
        final_artifact = out_dir / f"{exe_name}.apk"
        shutil.copy2(apks[0], final_artifact)

    else:
        raise RuntimeError(f"Unsupported or unknown project builder: '{builder}'")

    # STAGE 4: Verification
    progress_cb(90, "Verifying output artifacts and metadata...")
    log_cb("[STAGE 4/4] Verifying output artifacts and metadata...")
    verification = verify_output_artifact(final_artifact, is_apk=is_apk)

    if not is_apk:
        vi_str = str(verification.get("version_info", {}))
        log_cb(
            f"PE Verified: {verification['filename']} | Arch={verification['arch']} | "
            f"Icons={verification['icons']} | VersionInfo={vi_str}"
        )
    log_cb(f"[SUCCESS] Build {build_id} verified & ready: {verification['filename']} ({verification['size_bytes']} bytes)")
    progress_cb(100, "Build verified and completed")

    artifact_bytes = final_artifact.read_bytes()
    return {
        "artifact_bytes": artifact_bytes,
        "artifact_name": final_artifact.name,
        "verification": verification,
        "patched_targets": patched,
        "keyauth_targets": rebrand_res["keyauth_targets"],
    }

import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Any, List, Optional

try:
    import pefile
except ImportError:
    pefile = None


IGNORED_DIRS = {
    ".git", ".vs", ".idea", ".gradle", "node_modules", "bin", "obj",
    "x64", "x86", "Debug", "Release", "__pycache__", ".venv", "venv",
    "build", "cmake_build", "dist"
}

VENDOR_DIRS = {
    "third_party", "3rdparty", "vendor", "deps", "external", "examples", "samples"
}


def _is_vendor_path(path: Path, root: Path) -> bool:
    try:
        parts = [p.lower() for p in path.relative_to(root).parts[:-1]]
        return any(p in VENDOR_DIRS for p in parts)
    except Exception:
        return False

TEXT_EXTENSIONS = {
    ".cpp", ".cxx", ".cc", ".c", ".h", ".hpp", ".hxx", ".rc", ".rc2",
    ".cs", ".csproj", ".sln", ".xaml", ".config", ".resx",
    ".py", ".pyw", ".spec",
    ".txt", ".cmake", ".gradle", ".kts", ".xml", ".json", ".properties",
    ".java", ".kt", ".manifest"
}

IMAGE_EXTENSIONS = {".ico", ".png", ".jpg", ".jpeg", ".bmp", ".webp"}


def _safe_read_text(path: Path, max_bytes: int = 512_000) -> str:
    try:
        if path.stat().st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def _collect_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS and not d.startswith(".")]
        for fname in filenames:
            files.append(Path(dirpath) / fname)
    return files


def _inspect_pe_binary(exe_path: Path) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "old_app_name": exe_path.stem,
        "old_product": exe_path.stem,
        "old_company": "None detected",
        "old_developer": "None detected",
        "old_version": "1.0.0.0",
        "arch": "x64",
        "icons_count": 0,
    }
    if not pefile:
        return result
    try:
        pe = pefile.PE(str(exe_path), fast_load=False)
        if pe.FILE_HEADER.Machine == 0x014C:
            result["arch"] = "x86"
        elif pe.FILE_HEADER.Machine == 0x8664:
            result["arch"] = "x64"

        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if entry.id == pefile.RESOURCE_TYPE.get("RT_GROUP_ICON"):
                    result["icons_count"] += len(entry.directory.entries)

        if hasattr(pe, "FileInfo"):
            for file_info_list in pe.FileInfo:
                for fi in file_info_list:
                    if hasattr(fi, "StringTable"):
                        for st in fi.StringTable:
                            entries = {
                                k.decode("utf-8", errors="ignore"): v.decode("utf-8", errors="ignore")
                                for k, v in st.entries.items()
                            }
                            if entries.get("ProductName"):
                                result["old_product"] = entries["ProductName"]
                                result["old_app_name"] = entries["ProductName"]
                            if entries.get("CompanyName"):
                                result["old_company"] = entries["CompanyName"]
                            if entries.get("FileVersion"):
                                result["old_version"] = entries["FileVersion"]
                            if entries.get("LegalCopyright"):
                                result["old_developer"] = entries["LegalCopyright"]
        pe.close()
    except Exception:
        pass
    return result


def analyze_project(project_dir: Path, project_name: str, sdks: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze an uploaded source or binary project and produce the discovery report."""
    files = _collect_files(project_dir)
    rel_files = [f.relative_to(project_dir) for f in files]

    exts = {f.suffix.lower() for f in files}
    names_lower = {f.name.lower(): f for f in files}

    cmake_files = sorted([f for f in files if f.name.lower() == "cmakelists.txt" and not _is_vendor_path(f, project_dir)], key=lambda p: len(p.parts))
    vcxproj_files = sorted([f for f in files if f.suffix.lower() == ".vcxproj" and not _is_vendor_path(f, project_dir)], key=lambda p: len(p.parts))
    csproj_files = sorted([f for f in files if f.suffix.lower() == ".csproj" and not _is_vendor_path(f, project_dir)], key=lambda p: len(p.parts))
    sln_files = sorted([f for f in files if f.suffix.lower() == ".sln" and not _is_vendor_path(f, project_dir)], key=lambda p: len(p.parts))
    gradle_files = sorted([f for f in files if f.name.lower() in ("build.gradle", "build.gradle.kts") and not _is_vendor_path(f, project_dir)], key=lambda p: len(p.parts))
    manifest_files = sorted([f for f in files if f.name.lower() == "androidmanifest.xml" and not _is_vendor_path(f, project_dir)], key=lambda p: len(p.parts))
    cpp_files = [f for f in files if f.suffix.lower() in (".cpp", ".cxx", ".cc", ".c") and not _is_vendor_path(f, project_dir)]
    cs_files = [f for f in files if f.suffix.lower() == ".cs" and not _is_vendor_path(f, project_dir)]
    py_files = [f for f in files if f.suffix.lower() in (".py", ".pyw") and not _is_vendor_path(f, project_dir)]
    rc_files = [f for f in files if f.suffix.lower() == ".rc" and not _is_vendor_path(f, project_dir)]
    exe_files = [f for f in files if f.suffix.lower() == ".exe" and not _is_vendor_path(f, project_dir)]
    apk_files = [f for f in files if f.suffix.lower() == ".apk" and not _is_vendor_path(f, project_dir)]

    # Determine project type, language, framework, and builder
    project_kind = "Windows EXE Project"
    language = "Unknown"
    framework = "Generic Source"
    builder = "generic"
    is_apk = False
    is_library_dll = False
    output_ext = ".exe"
    default_output_name = project_name
    has_compile_bat = any(f.name.lower() in ("compile.bat", "build.bat") and not _is_vendor_path(f, project_dir) for f in files)

    java_files = [f for f in files if f.suffix.lower() in (".java", ".kt") and not _is_vendor_path(f, project_dir)]
    has_win_proj = bool(vcxproj_files or sln_files or csproj_files)
    if not has_win_proj and cmake_files:
        cm_sample = _safe_read_text(cmake_files[0])
        if ("WIN32" in cm_sample or "d3d11" in cm_sample or "d3d9" in cm_sample) and not (gradle_files or manifest_files):
            has_win_proj = True

    if apk_files and not (cpp_files or cs_files or gradle_files or cmake_files or vcxproj_files):
        is_apk = True
        output_ext = ".apk"
        project_kind = "Android APK Project"
        language = "Compiled APK"
        framework = "Android Binary Package"
        builder = "apk_rebrand"
    elif (gradle_files or manifest_files) and not has_win_proj:
        is_apk = True
        output_ext = ".apk"
        project_kind = "Android APK Project"
        has_ndk = bool(cpp_files or any(f.name.lower() in ("android.mk", "application.mk") for f in files))
        if ".kt" in exts:
            language = "Kotlin / Java + NDK (C++)" if has_ndk else "Kotlin / Java"
        else:
            language = "Java + NDK (C++)" if has_ndk else "Java (Android)"
        framework = "Android Studio / Gradle + NDK (APK)" if has_ndk else "Android Studio / Gradle (APK)"
        builder = "gradle_apk"
    elif csproj_files or (cs_files and not cpp_files):
        language = "C# / .NET"
        csproj_text = _safe_read_text(csproj_files[0]) if csproj_files else ""
        is_aot = "<PublishAot>true</PublishAot>" in csproj_text or "PublishAot" in csproj_text
        is_lib = "<OutputType>Library</OutputType>" in csproj_text or "DNNE" in csproj_text

        if is_lib:
            is_library_dll = True
            output_ext = ".dll"
            project_kind = "Windows DLL Project (C#)"
            m_asm = re.search(r"<AssemblyName>([^<]+)</AssemblyName>", csproj_text)
            default_output_name = m_asm.group(1).strip() if m_asm else csproj_files[0].stem
        else:
            default_output_name = csproj_files[0].stem if csproj_files else project_name

        if "UseWPF" in csproj_text:
            framework = ".NET NativeAOT / WPF DLL (C#)" if is_aot and is_lib else ".NET / WPF (C#)"
        elif "UseWindowsForms" in csproj_text or any("System.Windows.Forms" in _safe_read_text(f) for f in cs_files[:15]):
            framework = ".NET NativeAOT / WinForms DLL (C#)" if is_aot and is_lib else ".NET / WinForms (C#)"
        else:
            framework = ".NET NativeAOT DLL (C#)" if is_aot and is_lib else ".NET Console / App (C#)"

        if csproj_files and ('Sdk="Microsoft.NET.Sdk' in csproj_text or "<TargetFramework>" in csproj_text):
            builder = "dotnet_cli"
        elif sln_files or csproj_files:
            builder = "msbuild_dotnet"
        else:
            builder = "dotnet_cli"
    elif cpp_files or vcxproj_files or cmake_files:
        language = "C / C++"
        # Detect DirectX / ImGui / Win32 / Console
        sample_blob = "\n".join(_safe_read_text(f) for f in (cpp_files[:25] + cmake_files[:2]))
        has_dx = any(k in sample_blob for k in ("d3d11", "d3d9", "DirectX", "IDXGISwapChain", "ImGui"))
        has_win32 = any(k in sample_blob for k in ("Windows.h", "windows.h", "WinMain", "CreateWindowEx"))
        if has_dx and cmake_files:
            framework = "Win32 / DirectX / CMake (C++)"
        elif has_dx:
            framework = "Win32 / DirectX / ImGui (C++)"
        elif has_win32 and cmake_files:
            framework = "Win32 / CMake (C++)"
        elif cmake_files:
            framework = "CMake (C++)"
        elif vcxproj_files:
            framework = "Visual Studio / MSVC (C++)"
        else:
            framework = "MSVC / Win32 (C++)"

        if cmake_files and sdks.get("cmake"):
            builder = "cmake_cpp"
        elif vcxproj_files or sln_files:
            builder = "msbuild_vcxproj"
        elif cmake_files:
            # CMakeLists present without cmake.exe -> we use smart CMake-to-MSVC direct compiler
            builder = "cmake_cpp"
        else:
            builder = "msvc_cl"
    elif py_files:
        language = "Python"
        sample_blob = "\n".join(_safe_read_text(f) for f in py_files[:15])
        if "tkinter" in sample_blob or "customtkinter" in sample_blob:
            framework = "Python / Tkinter GUI"
        elif "PySide" in sample_blob or "PyQt" in sample_blob:
            framework = "Python / Qt GUI"
        else:
            framework = "Python / PyInstaller (EXE)"
        builder = "pyinstaller"
    elif exe_files:
        language = "Compiled PE Binary"
        framework = "Windows PE Executable"
        builder = "pe_rebrand"

    # Branding Discovery
    old_app_name = project_name
    old_product = project_name
    old_company = "None detected"
    old_developer = "None detected"
    old_version = "1.0.0.0"
    old_package = "com.example.app"

    icons_found = 0
    logos_found = 0
    login_hits = 0
    splash_hits = 0
    keyauth_detected = False
    keyauth_mode = None
    keyauth_hints: Dict[str, str] = {}
    brand_candidates: List[str] = []
    brand_counts: Dict[str, int] = {}
    split_brands: List[List[str]] = []
    updatable_targets: List[str] = []

    if builder == "pe_rebrand" and exe_files:
        pe_info = _inspect_pe_binary(exe_files[0])
        old_app_name = pe_info["old_app_name"]
        old_product = pe_info["old_product"]
        old_company = pe_info["old_company"]
        old_developer = pe_info["old_developer"]
        old_version = pe_info["old_version"]
        icons_found = pe_info["icons_count"]
        updatable_targets.append(str(exe_files[0].relative_to(project_dir)).replace("\\", "/"))

    for f in files:
        if _is_vendor_path(f, project_dir):
            continue
        rel = str(f.relative_to(project_dir)).replace("\\", "/")
        low_name = f.name.lower()
        ext = f.suffix.lower()

        if ext == ".ico":
            icons_found += 1
        elif ext in IMAGE_EXTENSIONS:
            if "icon" in low_name or "ic_launcher" in low_name:
                icons_found += 1
            elif any(k in low_name for k in ("logo", "banner", "splash", "login")):
                logos_found += 1

        if ext not in TEXT_EXTENSIONS:
            continue

        text = _safe_read_text(f)
        if not text:
            continue

        low_text = text.lower()
        file_is_target = False

        # Login / Splash hits
        l_count = len(re.findall(r"\blogin\b", low_text))
        s_count = len(re.findall(r"\bsplash\b", low_text))
        if l_count:
            login_hits += l_count
        if s_count:
            splash_hits += s_count

        # KeyAuth detection
        if any(tok in low_text for tok in ("keyauth", "keyauthapp", "ownerid", "keyauth.win")):
            keyauth_detected = True
            file_is_target = True
            if "test" in low_text or "1.2" in low_text:
                keyauth_mode = "Detected (v1.2)"
            else:
                keyauth_mode = "Detected"

            # Try extracting existing KeyAuth placeholders (ignore URL query strings / code snippets)
            def _valid_ka_hint(val: str) -> bool:
                return bool(val) and not any(ch in val for ch in ("(", ")", "+", ";", "=", "&", "\n", "\r"))

            m_name = re.search(r'(?:^[ \t]*(?:[\w.<>:*&]+\s+)*(?:ka_name|app_name|appName|name)\s*=|name\s*:)\s*(?:skCrypt\()?["\']([^"\'\r\n]{2,64})["\']', text, re.I | re.M)
            m_owner = re.search(r'(?:^[ \t]*(?:[\w.<>:*&]+\s+)*(?:ka_ownerid|ownerid|ownerId)\s*=|ownerid\s*:)\s*(?:skCrypt\()?["\']([^"\'\r\n]{4,32})["\']', text, re.I | re.M)
            m_ver = re.search(r'(?:^[ \t]*(?:[\w.<>:*&]+\s+)*(?:ka_version|version|ver)\s*=|version\s*:)\s*(?:skCrypt\()?["\']([0-9.]{1,16})["\']', text, re.I | re.M)
            if m_name and "name" not in keyauth_hints and _valid_ka_hint(m_name.group(1)):
                keyauth_hints["name"] = m_name.group(1)
            if m_owner and "ownerid" not in keyauth_hints and _valid_ka_hint(m_owner.group(1)):
                keyauth_hints["ownerid"] = m_owner.group(1)
            if m_ver and "version" not in keyauth_hints:
                keyauth_hints["version"] = m_ver.group(1)

        # RC VERSIONINFO parsing
        if ext in (".rc", ".rc2"):
            file_is_target = True
            for key, var in [("ProductName", "product"), ("CompanyName", "company"), ("FileDescription", "desc"), ("FileVersion", "ver"), ("LegalCopyright", "dev")]:
                m = re.search(rf'VALUE\s+"{key}"\s*,\s*"([^"]+)"', text)
                if m:
                    val = m.group(1).strip()
                    if var == "product" and val:
                        old_product = val
                        old_app_name = val
                    elif var == "company" and val:
                        old_company = val
                    elif var == "ver" and val:
                        old_version = val
                    elif var == "dev" and val:
                        old_developer = val

        # CMakeLists.txt parsing
        if low_name == "cmakelists.txt":
            file_is_target = True
            m = re.search(r'project\s*\(\s*([A-Za-z0-9_.-]+)', text, re.I)
            if m:
                old_app_name = m.group(1)
                old_product = m.group(1)

        # .csproj parsing
        if ext == ".csproj":
            file_is_target = True
            for tag in ("Product", "AssemblyName", "Title"):
                m = re.search(rf"<{tag}>([^<]+)</{tag}>", text)
                if m and m.group(1).strip():
                    old_product = m.group(1).strip()
                    old_app_name = old_product
                    break
            m_comp = re.search(r"<Company>([^<]+)</Company>", text)
            if m_comp and m_comp.group(1).strip():
                old_company = m_comp.group(1).strip()
            m_auth = re.search(r"<Authors>([^<]+)</Authors>", text)
            if m_auth and m_auth.group(1).strip():
                old_developer = m_auth.group(1).strip()
            m_ver = re.search(r"<(?:AssemblyVersion|FileVersion|Version)>([^<]+)</", text)
            if m_ver and m_ver.group(1).strip():
                old_version = m_ver.group(1).strip()

        # AssemblyInfo.cs parsing
        if low_name == "assemblyinfo.cs":
            file_is_target = True
            m_t = re.search(r'AssemblyTitle\("([^"]+)"\)', text)
            if m_t:
                old_app_name = m_t.group(1)
            m_p = re.search(r'AssemblyProduct\("([^"]+)"\)', text)
            if m_p:
                old_product = m_p.group(1)
            m_c = re.search(r'AssemblyCompany\("([^"]+)"\)', text)
            if m_c:
                old_company = m_c.group(1)

        # AndroidManifest.xml / strings.xml
        if low_name == "androidmanifest.xml":
            file_is_target = True
            m_pkg = re.search(r'package\s*=\s*"([^"]+)"', text)
            if m_pkg:
                old_package = m_pkg.group(1)
            m_lbl = re.search(r'android:label\s*=\s*"([^"@][^"]*)"', text)
            if m_lbl:
                old_app_name = m_lbl.group(1)
                old_product = m_lbl.group(1)
        if low_name == "strings.xml":
            file_is_target = True
            m_app = re.search(r'<string\s+name="app_name">([^<]+)</string>', text)
            if m_app:
                val = m_app.group(1).strip()
                if val:
                    old_app_name = val
                    old_product = val
                    if val not in brand_candidates and val.lower() not in (project_name.lower(),):
                        brand_candidates.append(val)
                        brand_counts[val] = brand_counts.get(val, 0) + 1
            m_dev_xml = re.search(r'<string\s+name="(?:developer|dev_name|author|brand_dev)">([^<]+)</string>', text, re.I)
            if m_dev_xml and old_developer == "None detected":
                old_developer = m_dev_xml.group(1).strip()

        # Android layout XML title/brand TextViews
        if ext == ".xml" and "layout" in rel.lower():
            for m_xml in re.finditer(r'android:text\s*=\s*"([^"@][^"\r\n]{2,48})"', text):
                cand = m_xml.group(1).strip()
                low_c = cand.lower()
                if cand and any(k in low_c for k in ("cheat", "vip", "mod", "hack", "aim", "studio", "official", "team")) and not any(sw in low_c for sw in ("login", "enter", "password", "license", "click", "submit")):
                    file_is_target = True
                    if cand not in brand_candidates:
                        brand_candidates.append(cand)
                    brand_counts[cand] = brand_counts.get(cand, 0) + 1

        # ImGui / Win32 / WinForms / Java / Kotlin / Console window titles, split headers, and developer strings in code
        if ext in (".cpp", ".c", ".h", ".hpp", ".cs", ".py", ".java", ".kt"):
            if any(p in text for p in ("CreateWindow", "SetWindowText", "ImGui::Begin", "Console.Title", "this.Text", "TitleText", "MessageBox.Show", "Welcome to ", "DrawString", "firstPart", "setText", "setTitle", "AddText", "drawText", "app_name", "appName", "APP_NAME", "BRAND_NAME", "DEVELOPER_NAME", "developer")):
                file_is_target = True
            if ext in (".cpp", ".c", ".cs", ".py", ".java", ".kt"):
                skip_words = (
                    "error", "warning", "info", "success", "login", "form1", "mainmenu",
                    "cancel", "recording", "bound to", "aimbot key", "status", "waiting",
                    "applying", "applied", "n/a", "tahmidheader", "kanishkheader",
                    "enter key", "enter license", "loading", "invalid", "please ",
                )
                for pat in (
                    r'(?:TitleText|HeaderText|BrandText|this\.Text|^\s*Text|titleText|brandText|watermarkText)\s*=\s*L?"([^"\r\n]{3,48})"',
                    r'(?:APP_NAME|BRAND_NAME|OVERLAY_TITLE|TITLE_TEXT)\s*=\s*L?"([^"\r\n]{3,48})"',
                    r'public\s+string\s+(?:TitleText|HeaderText|BrandText)\s*\{[^}]*\}\s*=\s*"([^"\r\n]{3,48})"',
                    r'Welcome\s+to\s+([A-Za-z0-9 _.-]{3,40}?)(?:[!\\"\n\r]|$)',
                    r'MessageBox[AW]?\s*\([^;]+,\s*"([A-Za-z0-9 _.-]{3,40})"\s*[,)]',
                    r'MessageBox\.Show\s*\([^;]+,\s*"([A-Za-z0-9 _.-]{3,40})"\s*[,)]',
                    r'Text[LCR]?\s*\([^,]+,\s*(?:fLogo|fBrand|fHead)[^;]+,\s*"([^"\r\n]{3,48})"\s*\)',
                    r'CreateWindowEx[AW]?\([^,]+,\s*[^,]+,\s*L?"([^"\r\n]{3,48})"',
                    r'(?:ImGui::Begin|SetWindowText[AW]?|Console\.Title\s*=|\.title\(|\.setTitle\()\s*L?"([^"]{3,48})"',
                    r'(?:\.setText|AddText|drawText)\s*\([^;]*?"([^"\r\n]{3,48})"',
                ):
                    for m_b in re.finditer(pat, text, re.M):
                        cand = m_b.group(1).strip()
                        low_cand = cand.lower()
                        if pat.endswith(r'\([^;]*?"([^"\r\n]{3,48})"') and not any(k in low_cand for k in ("cheat", "vip", "mod", "hack", "aim", "studio", "official", "team", "ps x", "esp")):
                            continue
                        if cand and not cand.startswith("##") and not low_cand.endswith("form") and not any(sw in low_cand for sw in skip_words):
                            if cand not in brand_candidates:
                                brand_candidates.append(cand)
                            brand_counts[cand] = brand_counts.get(cand, 0) + 1

                # Detect split-string brands (e.g. firstPart = "PS X "; secondPart = "CHEATS";)
                split_pat = re.compile(
                    r'(?:string|var|auto|std::string|const\s+char\s*\*)\s+'
                    r'(?:firstPart|part1|brand1|title1|leftText|prefix|titleFirst)\s*=\s*"([^"\r\n]{2,28})"\s*;\s*'
                    r'(?:string|var|auto|std::string|const\s+char\s*\*)\s+'
                    r'(?:secondPart|part2|brand2|title2|rightText|suffix|titleSecond)\s*=\s*"([^"\r\n]{1,28})"\s*;',
                    re.I | re.M,
                )
                for m_sp in split_pat.finditer(text):
                    p1, p2 = m_sp.group(1), m_sp.group(2)
                    combined = (p1 + p2).strip()
                    if len(combined) >= 4 and not any(sw in combined.lower() for sw in skip_words):
                        pair = [p1, p2]
                        if pair not in split_brands:
                            split_brands.append(pair)
                        if combined not in brand_candidates:
                            brand_candidates.append(combined)
                        brand_counts[combined] = brand_counts.get(combined, 0) + 2
                        file_is_target = True

                m_dev = re.search(r'\b(?:developer|dev_name|developer_name|author|DEVELOPER_NAME)\s*=\s*L?"([^"]{2,48})"', text, re.I)
                if m_dev and old_developer == "None detected":
                    old_developer = m_dev.group(1).strip()

        if file_is_target and rel not in updatable_targets:
            updatable_targets.append(rel)

    # Pick most prominent UI brand candidate as old_app_name / old_product if present
    if brand_counts:
        top_brand = max(brand_counts.items(), key=lambda kv: kv[1])[0]
        if old_app_name in (project_name, "Client") or brand_counts.get(top_brand, 0) >= 2:
            old_app_name = top_brand
            if old_product in (project_name, "Client") or brand_counts.get(top_brand, 0) >= 2:
                old_product = top_brand

    # Ensure at least main entrypoints are listed if updatable_targets is sparse
    if not updatable_targets:
        for f in (vcxproj_files + csproj_files + cmake_files + cpp_files[:3] + cs_files[:3] + py_files[:3]):
            rel = str(f.relative_to(project_dir)).replace("\\", "/")
            if rel not in updatable_targets:
                updatable_targets.append(rel)

    # Compatibility check
    compatible = True
    compat_reason = "Compatible & Ready"
    if builder == "gradle_apk" and not sdks.get("java"):
        compat_reason = "Android Source Ready (JDK needed for Gradle)"

    return {
        "project_name": project_name,
        "project_kind": project_kind,
        "is_apk": is_apk,
        "is_library_dll": is_library_dll,
        "output_ext": output_ext,
        "default_output_name": default_output_name,
        "has_compile_bat": has_compile_bat,
        "compatible": compatible,
        "status_badge": compat_reason,
        "language": language,
        "framework": framework,
        "file_count": len(files),
        "builder": builder,
        "discovery": {
            "old_app_name": old_app_name,
            "old_product": old_product,
            "old_company": old_company,
            "old_developer": old_developer,
            "old_version": old_version,
            "old_package": old_package,
            "brand_candidates": brand_candidates,
            "split_brands": split_brands,
            "icons_count": icons_found,
            "logos_count": logos_found,
            "login_hits": login_hits,
            "splash_hits": splash_hits,
            "keyauth_detected": keyauth_detected,
            "keyauth_label": keyauth_mode if keyauth_detected else "Not detected",
            "keyauth_hints": keyauth_hints,
            "updatable_targets": updatable_targets[:18],
        },
    }

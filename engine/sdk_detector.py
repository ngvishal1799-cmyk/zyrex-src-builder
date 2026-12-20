import os
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Any, Optional


def _find_first_existing(paths):
    for p in paths:
        if p and os.path.exists(p):
            return str(p)
    return None


def detect_sdks() -> Dict[str, Any]:
    """Detect locally installed compilers, SDKs, and build tools on Windows."""
    info: Dict[str, Any] = {
        "msvc_cl": None,
        "vcvars64": None,
        "vcvars32": None,
        "msbuild": None,
        "cmake": None,
        "rc_exe": None,
        "windows_sdk_version": None,
        "vs_installation": None,
        "dotnet": shutil.which("dotnet"),
        "dotnet_sdks": [],
        "python": shutil.which("python"),
        "pyinstaller": False,
        "java": shutil.which("java"),
        "mingw_gxx": shutil.which("x86_64-w64-mingw32-g++"),
        "mingw_windres": shutil.which("x86_64-w64-mingw32-windres"),
        "android_sdk": None,
        "android_build_tools": None,
        "summary_items": [],
        "compilers": [],
    }

    # Visual Studio 2022 / 2019 detection via vswhere
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    vs_paths = []
    if vswhere.exists():
        try:
            out = subprocess.check_output(
                [str(vswhere), "-all", "-products", "*", "-property", "installationPath"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            vs_paths = [line.strip() for line in out.splitlines() if line.strip()]
        except Exception:
            pass

    for fallback in [
        r"C:\Program Files\Microsoft Visual Studio\2022\Community",
        r"C:\Program Files\Microsoft Visual Studio\2022\Professional",
        r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise",
        r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools",
    ]:
        if fallback not in vs_paths and os.path.exists(fallback):
            vs_paths.append(fallback)

    if vs_paths:
        vs_root = Path(vs_paths[0])
        info["vs_installation"] = str(vs_root)

        msbuild_cand = vs_root / "MSBuild" / "Current" / "Bin" / "MSBuild.exe"
        if msbuild_cand.exists():
            info["msbuild"] = str(msbuild_cand)

        vcvars64 = vs_root / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
        vcvars32 = vs_root / "VC" / "Auxiliary" / "Build" / "vcvars32.bat"
        if vcvars64.exists():
            info["vcvars64"] = str(vcvars64)
        if vcvars32.exists():
            info["vcvars32"] = str(vcvars32)

        msvc_root = vs_root / "VC" / "Tools" / "MSVC"
        if msvc_root.exists():
            versions = sorted([d for d in msvc_root.iterdir() if d.is_dir()], reverse=True)
            for ver_dir in versions:
                cl_cand = ver_dir / "bin" / "Hostx64" / "x64" / "cl.exe"
                if cl_cand.exists():
                    info["msvc_cl"] = str(cl_cand)
                    break

        cmake_cand = vs_root / "Common7" / "IDE" / "CommonExtensions" / "Microsoft" / "CMake" / "CMake" / "bin" / "cmake.exe"
        if cmake_cand.exists():
            info["cmake"] = str(cmake_cand)

    if not info["cmake"]:
        zyrex_cmake = Path(os.environ.get("LOCALAPPDATA", "")) / "ZyrexTools" / "cmake" / "bin" / "cmake.exe"
        info["cmake"] = str(zyrex_cmake) if zyrex_cmake.exists() else shutil.which("cmake")
    if not info["dotnet"]:
        local_dotnet = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "dotnet" / "dotnet.exe"
        if local_dotnet.exists():
            info["dotnet"] = str(local_dotnet)
    if not info["msbuild"]:
        info["msbuild"] = shutil.which("msbuild")
    if not info["msvc_cl"]:
        info["msvc_cl"] = shutil.which("cl")

    # Windows SDK rc.exe
    kits_bin = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "bin"
    if kits_bin.exists():
        sdk_vers = sorted([d for d in kits_bin.iterdir() if d.is_dir() and d.name.startswith("10.")], reverse=True)
        for sv in sdk_vers:
            rc_cand = sv / "x64" / "rc.exe"
            if rc_cand.exists():
                info["rc_exe"] = str(rc_cand)
                info["windows_sdk_version"] = sv.name
                break

    # .NET SDKs
    if info["dotnet"]:
        try:
            out = subprocess.check_output([info["dotnet"], "--list-sdks"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            info["dotnet_sdks"] = [line.strip() for line in out.splitlines() if line.strip()]
        except Exception:
            pass

    # PyInstaller check
    if info["python"]:
        try:
            rc = subprocess.run(
                [info["python"], "-m", "PyInstaller", "--version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            info["pyinstaller"] = rc.returncode == 0
        except Exception:
            pass

    # Java JDK / ZyrexTools JDK 17 / Android Studio JBR detection
    if not info["java"]:
        for root_cand in [
            Path(os.environ.get("LOCALAPPDATA", "")) / "ZyrexTools" / "jdk17",
            Path(r"C:\Program Files\Android\Android Studio\jbr"),
            Path(r"C:\Program Files\Android\Android Studio\jre"),
            Path(os.environ.get("JAVA_HOME", "")),
            Path(r"C:\Program Files\Eclipse Adoptium"),
            Path(r"C:\Program Files\Java"),
            Path(r"C:\Program Files\Microsoft"),
            Path(r"C:\Program Files\Zulu"),
        ]:
            if root_cand and str(root_cand) and root_cand.exists():
                found_java = next(root_cand.rglob("java.exe"), None)
                if found_java:
                    info["java"] = str(found_java)
                    info["java_home"] = str(found_java.parent.parent)
                    break
    else:
        info["java_home"] = str(Path(info["java"]).resolve().parent.parent)

    # Android SDK
    local_android = Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"
    if local_android.exists():
        info["android_sdk"] = str(local_android)
        bt_dir = local_android / "build-tools"
        if bt_dir.exists():
            bts = sorted([d for d in bt_dir.iterdir() if d.is_dir()], reverse=True)
            if bts:
                info["android_build_tools"] = str(bts[0])

    # Build human-readable summary matching the screenshot style
    if info["msvc_cl"] or info["msbuild"]:
        info["summary_items"].append("MSVC C++ Build Tools (VCTools)")
    if info["windows_sdk_version"]:
        info["summary_items"].append(f"Windows SDK ({info['windows_sdk_version']})")
    elif info["rc_exe"]:
        info["summary_items"].append("Windows SDK")
    if info["cmake"]:
        info["summary_items"].append("CMake")
    if info["dotnet"]:
        info["summary_items"].append(".NET SDK")
    if info["pyinstaller"]:
        info["summary_items"].append("Python / PyInstaller")
    if info["android_sdk"]:
        info["summary_items"].append("Android SDK")
    if info["java"]:
        info["summary_items"].append("Java JDK")
    if info["mingw_gxx"]:
        info["summary_items"].append("MinGW-w64 (Windows .exe)")

    if info["cmake"] and info["msvc_cl"]:
        info["compilers"].append("CMake + Visual Studio 17 2022 (cl.exe)")
    elif info["msvc_cl"] or info["msbuild"]:
        info["compilers"].append("Visual Studio 17 2022 (MSBuild / cl.exe)")
    elif info["mingw_gxx"]:
        info["compilers"].append("MinGW-w64 x86_64 (.exe cross-compiler)")
    if info["dotnet"]:
        info["compilers"].append("dotnet CLI")
    if info["pyinstaller"]:
        info["compilers"].append("PyInstaller")
    if info["android_build_tools"]:
        info["compilers"].append("Android Build-Tools")

    return info


def format_sdk_line(sdks: Dict[str, Any]) -> str:
    items = sdks.get("summary_items") or ["Python Standard Toolchain"]
    compilers = sdks.get("compilers") or []
    line = " • ".join(items)
    if compilers:
        line += " • Compilers: " + ", ".join(compilers)
    return line

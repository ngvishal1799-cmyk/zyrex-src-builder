import io
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Callable, Dict, Any

import requests


TOOLS_ROOT = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "ZyrexTools"

REQUIREMENT_CATALOG: Dict[str, Dict[str, str]] = {
    "jdk17": {
        "id": "jdk17",
        "label": "Java JDK 17",
        "btn_text": "Install Java JDK 17 & Rebuild",
    },
    "pyinstaller": {
        "id": "pyinstaller",
        "label": "PyInstaller",
        "btn_text": "Install PyInstaller & Rebuild",
    },
    "dotnet": {
        "id": "dotnet",
        "label": ".NET 9 SDK",
        "btn_text": "Install .NET SDK & Rebuild",
    },
    "cmake": {
        "id": "cmake",
        "label": "CMake",
        "btn_text": "Install CMake & Rebuild",
    },
    "android_sdk": {
        "id": "android_sdk",
        "label": "Android SDK",
        "btn_text": "Install Android SDK & Rebuild",
    },
    "msvc": {
        "id": "msvc",
        "label": "MSVC C++ Build Tools",
        "btn_text": "Install MSVC Build Tools",
    },
}


def _download_with_progress(
    url: str,
    dest_path: Path,
    log_cb: Callable[[str], None],
    progress_cb: Callable[[int, str], None],
    start_pct: int = 5,
    end_pct: int = 75,
    label: str = "package",
) -> None:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    with requests.get(url, stream=True, allow_redirects=True, timeout=60) as r:
        r.raise_for_status()
        total = int(r.headers.get("Content-Length", "0"))
        downloaded = 0
        last_pct_logged = -10
        with open(dest_path, "wb") as f:
            for chunk in r.iter_content(chunk_size=1024 * 256):
                if not chunk:
                    continue
                f.write(chunk)
                downloaded += len(chunk)
                if total > 0:
                    ratio = downloaded / total
                    pct = start_pct + int(ratio * (end_pct - start_pct))
                    mb_done = downloaded / (1024 * 1024)
                    mb_tot = total / (1024 * 1024)
                    progress_cb(pct, f"Downloading {label}: {mb_done:.1f} / {mb_tot:.1f} MB")
                    if int(ratio * 100) >= last_pct_logged + 15:
                        last_pct_logged = int(ratio * 100)
                        log_cb(f"[INSTALLER] Downloading {label}: {mb_done:.1f} MB / {mb_tot:.1f} MB ({int(ratio * 100)}%)")


def _extract_zip_clean(zip_path: Path, target_dir: Path, log_cb: Callable[[str], None]) -> None:
    if target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)
    target_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(target_dir)
    # Flatten single top-level directory if zip wrapped in one folder
    entries = list(target_dir.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0]
        for child in list(inner.iterdir()):
            shutil.move(str(child), str(target_dir / child.name))
        inner.rmdir()
    log_cb(f"[INSTALLER] Extracted files to {target_dir}")


def install_requirement(
    req_id: str,
    log_cb: Callable[[str], None],
    progress_cb: Callable[[int, str], None],
) -> Dict[str, Any]:
    """Download and install a missing build dependency into user-space %LOCALAPPDATA%."""
    TOOLS_ROOT.mkdir(parents=True, exist_ok=True)
    meta = REQUIREMENT_CATALOG.get(req_id)
    if not meta:
        raise RuntimeError(f"Unknown requirement id: {req_id}")

    log_cb(f"[INSTALLER] Starting installation for: {meta['label']}...")
    progress_cb(5, f"Preparing {meta['label']} installer...")

    if req_id == "jdk17":
        url = "https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse"
        tmp_zip = Path(tempfile.gettempdir()) / "zyrex_jdk17.zip"
        try:
            _download_with_progress(url, tmp_zip, log_cb, progress_cb, 5, 75, "Eclipse Temurin JDK 17")
            progress_cb(80, "Extracting Java JDK 17...")
            log_cb("[INSTALLER] Extracting Java JDK 17 archive...")
            jdk_dir = TOOLS_ROOT / "jdk17"
            _extract_zip_clean(tmp_zip, jdk_dir, log_cb)
            java_exe = jdk_dir / "bin" / "java.exe"
            if not java_exe.exists():
                raise RuntimeError("java.exe not found after extracting JDK 17 archive.")
            out = subprocess.check_output([str(java_exe), "-version"], stderr=subprocess.STDOUT, text=True, timeout=10)
            log_cb(f"[INSTALLER] Verified JDK 17:\n{out.strip()}")
            progress_cb(100, "Java JDK 17 installed & ready!")
            return {"ok": True, "installed_path": str(jdk_dir)}
        finally:
            if tmp_zip.exists():
                tmp_zip.unlink(missing_ok=True)

    elif req_id == "pyinstaller":
        py_bin = shutil.which("python") or "python"
        progress_cb(20, "Installing PyInstaller via pip...")
        proc = subprocess.Popen(
            [py_bin, "-m", "pip", "install", "--upgrade", "pyinstaller"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.stdout is not None
        for line in proc.stdout:
            s = line.rstrip("\r\n")
            if s:
                log_cb(s)
        proc.wait()
        if proc.returncode != 0:
            raise RuntimeError(f"pip install pyinstaller failed (exit {proc.returncode})")
        progress_cb(100, "PyInstaller installed & ready!")
        return {"ok": True}

    elif req_id == "dotnet":
        ps1_url = "https://dot.net/v1/dotnet-install.ps1"
        ps1_path = Path(tempfile.gettempdir()) / "zyrex_dotnet_install.ps1"
        try:
            _download_with_progress(ps1_url, ps1_path, log_cb, progress_cb, 5, 25, "dotnet-install.ps1")
            dotnet_dir = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "dotnet"
            progress_cb(35, "Installing .NET 9 SDK...")
            proc = subprocess.Popen(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1_path), "-Channel", "9.0", "-InstallDir", str(dotnet_dir)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                s = line.rstrip("\r\n")
                if s:
                    log_cb(s)
            proc.wait()
            if proc.returncode != 0:
                raise RuntimeError(f"dotnet-install.ps1 failed (exit {proc.returncode})")
            progress_cb(100, ".NET SDK installed & ready!")
            return {"ok": True, "installed_path": str(dotnet_dir)}
        finally:
            if ps1_path.exists():
                ps1_path.unlink(missing_ok=True)

    elif req_id == "cmake":
        rel_api = requests.get("https://api.github.com/repos/Kitware/CMake/releases/latest", timeout=15).json()
        asset = next((a for a in rel_api.get("assets", []) if a["name"].endswith("-windows-x86_64.zip")), None)
        if not asset:
            raise RuntimeError("Could not find CMake windows-x86_64.zip release asset.")
        tmp_zip = Path(tempfile.gettempdir()) / "zyrex_cmake.zip"
        try:
            _download_with_progress(asset["browser_download_url"], tmp_zip, log_cb, progress_cb, 5, 75, "CMake")
            progress_cb(80, "Extracting CMake...")
            cmake_dir = TOOLS_ROOT / "cmake"
            _extract_zip_clean(tmp_zip, cmake_dir, log_cb)
            progress_cb(100, "CMake installed & ready!")
            return {"ok": True, "installed_path": str(cmake_dir)}
        finally:
            if tmp_zip.exists():
                tmp_zip.unlink(missing_ok=True)

    elif req_id == "android_sdk":
        url = "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip"
        tmp_zip = Path(tempfile.gettempdir()) / "zyrex_android_cli.zip"
        sdk_root = Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"
        try:
            _download_with_progress(url, tmp_zip, log_cb, progress_cb, 5, 60, "Android SDK Command-line Tools")
            progress_cb(70, "Extracting Android SDK tools...")
            cli_dir = sdk_root / "cmdline-tools" / "latest"
            _extract_zip_clean(tmp_zip, cli_dir, log_cb)
            sdkmgr = cli_dir / "bin" / "sdkmanager.bat"
            if sdkmgr.exists():
                progress_cb(80, "Installing Android platforms & build-tools...")
                env = os.environ.copy()
                from engine.sdk_detector import detect_sdks
                sdks = detect_sdks()
                if sdks.get("java_home"):
                    env["JAVA_HOME"] = sdks["java_home"]
                subprocess.run(
                    [str(sdkmgr), f"--sdk_root={sdk_root}", "platform-tools", "platforms;android-34", "build-tools;34.0.0"],
                    input="y\ny\ny\ny\n",
                    text=True,
                    env=env,
                    timeout=300,
                )
            progress_cb(100, "Android SDK installed & ready!")
            return {"ok": True, "installed_path": str(sdk_root)}
        finally:
            if tmp_zip.exists():
                tmp_zip.unlink(missing_ok=True)

    elif req_id == "msvc":
        bt_url = "https://aka.ms/vs/17/release/vs_buildtools.exe"
        bt_exe = Path(tempfile.gettempdir()) / "vs_buildtools.exe"
        _download_with_progress(bt_url, bt_exe, log_cb, progress_cb, 5, 45, "Visual Studio Build Tools")
        progress_cb(55, "Running Visual Studio C++ Build Tools installer (this may prompt UAC)...")
        log_cb("[INSTALLER] Launching vs_buildtools.exe with VCTools workload...")
        rc = subprocess.call([
            str(bt_exe),
            "--add", "Microsoft.VisualStudio.Workload.VCTools",
            "--includeRecommended",
            "--passive",
            "--norestart",
        ])
        if rc not in (0, 3010):
            raise RuntimeError(f"vs_buildtools.exe exited with code {rc}")
        progress_cb(100, "MSVC C++ Build Tools installed!")
        return {"ok": True}

    raise RuntimeError(f"Unsupported requirement: {req_id}")

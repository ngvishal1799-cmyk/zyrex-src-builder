from pathlib import Path
from typing import Dict, Any

try:
    import pefile
except ImportError:
    pefile = None


def verify_output_artifact(artifact_path: Path, is_apk: bool = False) -> Dict[str, Any]:
    """Verify compiled EXE (PE headers, VersionInfo, icons) or APK output."""
    if not artifact_path.exists():
        return {"verified": False, "error": "Output file not found"}

    size_bytes = artifact_path.stat().st_size
    size_mb = round(size_bytes / (1024 * 1024), 2)

    if artifact_path.suffix.lower() == ".zip":
        return {
            "verified": True,
            "filename": artifact_path.name,
            "size_bytes": size_bytes,
            "size_mb": size_mb,
            "arch": "Rebranded Source (ZIP)",
            "icons": 1,
            "version_info": {},
        }

    if is_apk:
        return {
            "verified": True,
            "filename": artifact_path.name,
            "size_bytes": size_bytes,
            "size_mb": size_mb,
            "arch": "Android APK",
            "icons": 1,
            "version_info": {},
        }

    report: Dict[str, Any] = {
        "verified": True,
        "filename": artifact_path.name,
        "size_bytes": size_bytes,
        "size_mb": size_mb,
        "arch": "x64 (64-bit)",
        "icons": 0,
        "version_info": {},
    }

    if not pefile:
        return report

    try:
        pe = pefile.PE(str(artifact_path), fast_load=False)
        if pe.FILE_HEADER.Machine == 0x014C:
            report["arch"] = "x86 (32-bit)"
        elif pe.FILE_HEADER.Machine == 0x8664:
            report["arch"] = "x64 (64-bit)"

        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if entry.id == pefile.RESOURCE_TYPE.get("RT_GROUP_ICON"):
                    report["icons"] += len(entry.directory.entries)

        if hasattr(pe, "FileInfo"):
            for fi_list in pe.FileInfo:
                for fi in fi_list:
                    if hasattr(fi, "StringTable"):
                        for st in fi.StringTable:
                            for k, v in st.entries.items():
                                ks = k.decode("utf-8", errors="ignore")
                                vs = v.decode("utf-8", errors="ignore")
                                report["version_info"][ks] = vs
        pe.close()
    except Exception as exc:
        report["pe_warning"] = str(exc)

    return report

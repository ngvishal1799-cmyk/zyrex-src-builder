import atexit
import io
import json
import mimetypes
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
import zipfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse, unquote

import requests

from engine.analyzer import analyze_project
from engine.builder import run_build_pipeline, MissingRequirementError
from engine.installer import install_requirement, REQUIREMENT_CATALOG
from engine.samples import create_cpp_sample, create_csharp_sample
from engine.sdk_detector import detect_sdks, format_sdk_line

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
VIDEO_PATH = BASE_DIR / "BACKGROUND VIDEO" / "BACKGROUND VIDEO.mp4"

# Zero-Save Ephemeral Mode: never persist uploaded projects inside SRC BUILDER
_LEGACY_DATA = BASE_DIR / "data"
if _LEGACY_DATA.exists():
    shutil.rmtree(_LEGACY_DATA, ignore_errors=True)

EPHEM_ROOT = Path(tempfile.mkdtemp(prefix="zyrex_ephem_"))
PROJECTS_DIR = EPHEM_ROOT / "projects"
BUILDS_DIR = EPHEM_ROOT / "builds"
WARM_DIR = EPHEM_ROOT / "warm"
PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
BUILDS_DIR.mkdir(parents=True, exist_ok=True)
WARM_DIR.mkdir(parents=True, exist_ok=True)


def _cleanup_all_ephemeral() -> None:
    shutil.rmtree(EPHEM_ROOT, ignore_errors=True)


atexit.register(_cleanup_all_ephemeral)

SDKS = detect_sdks()
SDK_LINE = format_sdk_line(SDKS)

# In-memory registries guarded by lock
STATE_LOCK = threading.Lock()
PROJECTS: Dict[str, Dict[str, Any]] = {}
BUILDS: Dict[str, Dict[str, Any]] = {}
INSTALLS: Dict[str, Dict[str, Any]] = {}


def _sanitize_rel_path(rel: str) -> str:
    rel = rel.replace("\\", "/").lstrip("/")
    parts = [p for p in rel.split("/") if p not in ("", ".", "..")]
    return "/".join(parts)


def _strip_common_root(paths: List[str]) -> Tuple[str, List[str]]:
    """Strip top-level folder prefix if all uploaded files share one root directory."""
    if not paths:
        return "UploadedProject", []
    first_parts = [p.split("/")[0] for p in paths if "/" in p]
    if len(first_parts) == len(paths) and len(set(first_parts)) == 1:
        root_name = first_parts[0]
        stripped = [p[len(root_name) + 1:] for p in paths]
        return root_name, stripped
    return Path(paths[0]).stem or "UploadedProject", paths


def _parse_multipart(content_type: str, body: bytes) -> List[Tuple[str, str, bytes]]:
    """Fast offset-based multipart/form-data parser into (field_name, filename, data_bytes)."""
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type)
    if not m:
        raise ValueError("Missing multipart boundary")
    boundary = (m.group(1) or m.group(2)).encode("latin-1")
    delim = b"--" + boundary
    delim_len = len(delim)
    items: List[Tuple[str, str, bytes]] = []

    pos = body.find(delim)
    if pos == -1:
        return items
    pos += delim_len

    while pos < len(body):
        if body[pos : pos + 2] == b"--":
            break
        if body[pos : pos + 2] == b"\r\n":
            pos += 2
        next_pos = body.find(delim, pos)
        if next_pos == -1:
            break
        end_payload = next_pos - 2 if body[next_pos - 2 : next_pos] == b"\r\n" else next_pos
        header_end = body.find(b"\r\n\r\n", pos, end_payload)
        if header_end != -1:
            raw_headers = body[pos:header_end].decode("utf-8", errors="replace")
            cd_match = re.search(r"Content-Disposition:[^\r\n]*", raw_headers, re.I)
            if cd_match:
                cd = cd_match.group(0)
                name_m = re.search(r'\bname="([^"]*)"', cd)
                file_m = re.search(r'\bfilename="([^"]*)"', cd)
                items.append((
                    name_m.group(1) if name_m else "",
                    file_m.group(1) if file_m else "",
                    body[header_end + 4 : end_payload],
                ))
        pos = next_pos + delim_len
    return items


def _purge_project(pid: str) -> None:
    with STATE_LOCK:
        rec = PROJECTS.pop(pid, None)
        # Clear any old builds associated with that project from memory
        dead_bids = [bid for bid, b in BUILDS.items() if b.get("project_id") == pid]
        for bid in dead_bids:
            BUILDS.pop(bid, None)
    if rec:
        pdir = Path(rec["project_dir"])
        if pdir.exists():
            shutil.rmtree(pdir, ignore_errors=True)
    wdir = WARM_DIR / pid
    if wdir.exists():
        shutil.rmtree(wdir, ignore_errors=True)


def _register_project(proj_id: str, proj_dir: Path, proj_name: str) -> Dict[str, Any]:
    analysis = analyze_project(proj_dir, proj_name, SDKS)
    record = {
        "project_id": proj_id,
        "project_dir": str(proj_dir),
        "created_at": time.time(),
        "sdk_line": SDK_LINE,
        "analysis": analysis,
    }
    with STATE_LOCK:
        PROJECTS[proj_id] = record
    return {
        "project_id": proj_id,
        "sdk_line": SDK_LINE,
        "analysis": analysis,
    }


def _start_build_thread(build_id: str, proj_record: Dict[str, Any], payload: Dict[str, Any]) -> None:
    def _worker():
        build_dir = BUILDS_DIR / build_id
        build_dir.mkdir(parents=True, exist_ok=True)

        def log_cb(line: str):
            with STATE_LOCK:
                BUILDS[build_id]["logs"].append(line)

        def progress_cb(pct: int, stage: str):
            with STATE_LOCK:
                BUILDS[build_id]["progress"] = pct
                BUILDS[build_id]["stage_text"] = stage

        try:
            with STATE_LOCK:
                BUILDS[build_id]["status"] = "building"
            result = run_build_pipeline(
                build_id=build_id,
                src_dir=Path(proj_record["project_dir"]),
                build_dir=build_dir,
                warm_dir=WARM_DIR / proj_record["project_id"],
                analysis=proj_record["analysis"],
                sdks=SDKS,
                branding=payload["branding"],
                keyauth=payload["keyauth"],
                images=payload.get("images", {}),
                build_opts=payload.get("build_opts", {}),
                log_cb=log_cb,
                progress_cb=progress_cb,
            )
            with STATE_LOCK:
                BUILDS[build_id]["status"] = "succeeded"
                BUILDS[build_id]["progress"] = 100
                BUILDS[build_id]["result"] = result
        except MissingRequirementError as exc:
            log_cb(f"[ERROR] {exc}")
            with STATE_LOCK:
                BUILDS[build_id]["status"] = "failed"
                BUILDS[build_id]["error"] = str(exc)
                BUILDS[build_id]["missing_requirement"] = {
                    "id": exc.req_id,
                    "label": exc.label,
                    "btn_text": exc.btn_text,
                }
        except Exception as exc:
            log_cb(f"[ERROR] {exc}")
            with STATE_LOCK:
                BUILDS[build_id]["status"] = "failed"
                BUILDS[build_id]["error"] = str(exc)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()


class ZyrexRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, data: Any, status: int = 200) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _serve_file_with_range(self, file_path: Path, content_type: str, head_only: bool = False) -> None:
        if not file_path.exists() or not file_path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return

        st = file_path.stat()
        file_size = st.st_size
        etag = f'"{st.st_mtime_ns}-{file_size}"'
        range_hdr = self.headers.get("Range")

        if self.headers.get("If-None-Match") == etag and not range_hdr:
            self.send_response(HTTPStatus.NOT_MODIFIED)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            return

        try:
            if range_hdr:
                m = re.match(r"bytes=(\d*)-(\d*)", range_hdr)
                if m:
                    start = int(m.group(1)) if m.group(1) else 0
                    end = int(m.group(2)) if m.group(2) else file_size - 1
                    end = min(end, file_size - 1)
                    if start > end or start >= file_size:
                        self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                        self.send_header("Content-Range", f"bytes */{file_size}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    chunk_len = end - start + 1
                    self.send_response(HTTPStatus.PARTIAL_CONTENT)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Cache-Control", "public, max-age=86400")
                    self.send_header("ETag", etag)
                    self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
                    self.send_header("Content-Length", str(chunk_len))
                    self.end_headers()
                    if head_only:
                        return
                    with open(file_path, "rb") as f:
                        f.seek(start)
                        remaining = chunk_len
                        while remaining > 0:
                            buf = f.read(min(524288, remaining))
                            if not buf:
                                break
                            self.wfile.write(buf)
                            remaining -= len(buf)
                    return

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Cache-Control", "public, max-age=86400")
            self.send_header("ETag", etag)
            self.send_header("Content-Length", str(file_size))
            self.end_headers()
            if head_only:
                return
            with open(file_path, "rb") as f:
                while True:
                    buf = f.read(524288)
                    if not buf:
                        break
                    self.wfile.write(buf)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def do_HEAD(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path == "/media/background.mp4":
            return self._serve_file_with_range(VIDEO_PATH, "video/mp4", head_only=True)
        self.send_response(HTTPStatus.OK)
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path == "/api/health":
            return self._send_json({"ok": True, "sdk_line": SDK_LINE, "sdks": SDKS})

        if path == "/media/background.mp4":
            return self._serve_file_with_range(VIDEO_PATH, "video/mp4")

        m_bld = re.match(r"^/api/builds/([^/]+)$", path)
        if m_bld:
            bid = m_bld.group(1)
            with STATE_LOCK:
                b = BUILDS.get(bid)
                if not b:
                    return self._send_json({"error": "Build not found"}, 404)
                snapshot = dict(b)
                snapshot["logs"] = list(b["logs"])
                if snapshot.get("result"):
                    res_copy = dict(snapshot["result"])
                    res_copy.pop("artifact_bytes", None)
                    snapshot["result"] = res_copy
            return self._send_json(snapshot)

        m_inst = re.match(r"^/api/requirements/([^/]+)$", path)
        if m_inst:
            iid = m_inst.group(1)
            with STATE_LOCK:
                inst = INSTALLS.get(iid)
                if not inst:
                    return self._send_json({"error": "Install job not found"}, 404)
                snap = dict(inst)
                snap["logs"] = list(inst["logs"])
            return self._send_json(snap)

        m_dl = re.match(r"^/api/builds/([^/]+)/download$", path)
        if m_dl:
            bid = m_dl.group(1)
            with STATE_LOCK:
                b = BUILDS.get(bid)
            if not b or b.get("status") != "succeeded" or not b.get("result"):
                return self._send_json({"error": "Artifact not ready"}, 404)
            art_bytes = b["result"].get("artifact_bytes")
            art_name = b["result"].get("artifact_name", "output.bin")
            if not art_bytes:
                return self._send_json({"error": "Artifact data cleared"}, 404)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{art_name}"')
            self.send_header("Content-Length", str(len(art_bytes)))
            self.end_headers()
            self.wfile.write(art_bytes)
            return

        # Static frontend serving
        if path == "/" or path == "":
            target = WEB_DIR / "index.html"
        else:
            rel = path.lstrip("/")
            target = (WEB_DIR / rel).resolve()
            if not str(target).startswith(str(WEB_DIR.resolve())):
                self.send_error(HTTPStatus.FORBIDDEN)
                return

        if not target.exists() or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        ctype, _ = mimetypes.guess_type(str(target))
        raw = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        m = re.match(r"^/api/projects/([^/]+)$", parsed.path)
        if m:
            _purge_project(m.group(1))
            return self._send_json({"ok": True})
        self._send_json({"error": "Not found"}, 404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/projects/upload":
            try:
                ctype = self.headers.get("Content-Type", "")
                body = self._read_body()
                items = _parse_multipart(ctype, body)

                rel_paths_meta: List[str] = []
                file_entries: List[Tuple[str, bytes]] = []
                zip_entry: bytes = b""
                zip_name = ""

                for field, fname, data in items:
                    if field == "rel_path":
                        rel_paths_meta.append(data.decode("utf-8", errors="ignore"))
                    elif field == "prev_project_id":
                        old_pid = data.decode("utf-8", errors="ignore").strip()
                        if old_pid:
                            _purge_project(old_pid)
                    elif field == "zip_file" and fname.lower().endswith(".zip"):
                        zip_entry = data
                        zip_name = Path(fname).stem
                    elif field in ("files", "file") and fname:
                        file_entries.append((fname, data))

                proj_id = "prj_" + uuid.uuid4().hex[:10]
                proj_dir = PROJECTS_DIR / proj_id
                proj_dir.mkdir(parents=True, exist_ok=True)

                if zip_entry:
                    with zipfile.ZipFile(io.BytesIO(zip_entry)) as zf:
                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            clean_rel = _sanitize_rel_path(info.filename)
                            if not clean_rel:
                                continue
                            dest = proj_dir / clean_rel
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(zf.read(info.filename))
                    # Flatten single top-level directory if zip wrapped in one folder
                    top_entries = list(proj_dir.iterdir())
                    proj_name = zip_name or "UploadedProject"
                    if len(top_entries) == 1 and top_entries[0].is_dir():
                        proj_name = top_entries[0].name
                        inner = top_entries[0]
                        for child in list(inner.iterdir()):
                            shutil.move(str(child), str(proj_dir / child.name))
                        inner.rmdir()
                else:
                    if not file_entries:
                        return self._send_json({"error": "No files uploaded"}, 400)
                    raw_paths = []
                    for idx, (fname, _) in enumerate(file_entries):
                        rp = rel_paths_meta[idx] if idx < len(rel_paths_meta) else fname
                        raw_paths.append(_sanitize_rel_path(rp))

                    proj_name, stripped_paths = _strip_common_root(raw_paths)
                    for (_, data), s_rel in zip(file_entries, stripped_paths):
                        if not s_rel:
                            continue
                        dest = proj_dir / s_rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(data)

                resp = _register_project(proj_id, proj_dir, proj_name)
                return self._send_json(resp)
            except Exception as exc:
                return self._send_json({"error": f"Upload failed: {exc}"}, 400)

        if path == "/api/projects/load-sample":
            try:
                body = json.loads(self._read_body().decode("utf-8") or "{}")
                kind = body.get("kind", "cpp")
                proj_id = "prj_" + uuid.uuid4().hex[:10]
                proj_dir = PROJECTS_DIR / proj_id
                if kind == "csharp":
                    create_csharp_sample(proj_dir)
                    proj_name = "SampleCSharp"
                else:
                    create_cpp_sample(proj_dir)
                    proj_name = "SampleLoader"
                resp = _register_project(proj_id, proj_dir, proj_name)
                return self._send_json(resp)
            except Exception as exc:
                return self._send_json({"error": str(exc)}, 500)

        if path == "/api/keyauth/validate":
            try:
                body = json.loads(self._read_body().decode("utf-8") or "{}")
                app_name = body.get("app_name", "").strip()
                owner_id = body.get("owner_id", "").strip()
                secret = body.get("app_secret", "").strip()
                ver = body.get("app_version", "1.0").strip() or "1.0"
                endpoint = body.get("endpoint", "https://keyauth.win/api/1.2/").strip() or "https://keyauth.win/api/1.2/"
                if not endpoint.endswith("/"):
                    endpoint += "/"

                if not app_name or not owner_id:
                    return self._send_json({"valid": False, "message": "Application Name and Owner ID are required."}, 400)

                r = requests.post(
                    endpoint,
                    data={
                        "type": "init",
                        "ver": ver,
                        "name": app_name,
                        "ownerid": owner_id,
                    },
                    timeout=10,
                )
                try:
                    j = r.json()
                except Exception:
                    raw_txt = r.text.strip()
                    if "KeyAuth_Invalid" in raw_txt:
                        return self._send_json({"valid": False, "message": "KeyAuth rejected credentials: Application Name or Owner ID not found (KeyAuth_Invalid)."})
                    return self._send_json({"valid": False, "message": f"HTTP {r.status_code}: {raw_txt[:140] or 'Non-JSON response from KeyAuth endpoint'}"})

                if j.get("success"):
                    return self._send_json({
                        "valid": True,
                        "message": f"Connected to KeyAuth v1.2! App verified (sessionid issued, status: {j.get('message', 'Initialized')}).",
                        "appinfo": j.get("appinfo", {}),
                    })
                return self._send_json({
                    "valid": False,
                    "message": f"KeyAuth rejected credentials: {j.get('message', 'Unknown error')}",
                })
            except Exception as exc:
                return self._send_json({"valid": False, "message": f"Connection error: {exc}"})

        if path == "/api/projects/cleanup":
            try:
                body = json.loads(self._read_body().decode("utf-8") or "{}")
                pid = body.get("project_id")
                if pid:
                    _purge_project(pid)
                return self._send_json({"ok": True})
            except Exception:
                return self._send_json({"ok": True})

        if path == "/api/requirements/install":
            try:
                body = json.loads(self._read_body().decode("utf-8") or "{}")
                req_id = body.get("req_id", "").strip()
                if req_id not in REQUIREMENT_CATALOG:
                    return self._send_json({"error": f"Unknown requirement: {req_id}"}, 400)
                iid = "inst_" + uuid.uuid4().hex[:10]
                with STATE_LOCK:
                    INSTALLS[iid] = {
                        "install_id": iid,
                        "req_id": req_id,
                        "status": "installing",
                        "progress": 5,
                        "stage_text": f"Starting {REQUIREMENT_CATALOG[req_id]['label']} installation...",
                        "logs": [f"[INSTALLER] Queued {REQUIREMENT_CATALOG[req_id]['label']} installation..."],
                        "sdk_line": SDK_LINE,
                        "error": None,
                    }

                def _inst_worker():
                    global SDKS, SDK_LINE

                    def lcb(line: str):
                        with STATE_LOCK:
                            INSTALLS[iid]["logs"].append(line)

                    def pcb(pct: int, msg: str):
                        with STATE_LOCK:
                            INSTALLS[iid]["progress"] = pct
                            INSTALLS[iid]["stage_text"] = msg

                    try:
                        install_requirement(req_id, lcb, pcb)
                        new_sdks = detect_sdks()
                        new_line = format_sdk_line(new_sdks)
                        SDKS = new_sdks
                        SDK_LINE = new_line
                        with STATE_LOCK:
                            INSTALLS[iid]["status"] = "succeeded"
                            INSTALLS[iid]["progress"] = 100
                            INSTALLS[iid]["sdk_line"] = new_line
                    except Exception as exc:
                        lcb(f"[ERROR] {exc}")
                        with STATE_LOCK:
                            INSTALLS[iid]["status"] = "failed"
                            INSTALLS[iid]["error"] = str(exc)

                threading.Thread(target=_inst_worker, daemon=True).start()
                return self._send_json({"install_id": iid})
            except Exception as exc:
                return self._send_json({"error": str(exc)}, 400)

        if path == "/api/builds/start":
            try:
                payload = json.loads(self._read_body().decode("utf-8"))
                pid = payload.get("project_id")
                with STATE_LOCK:
                    proj_record = PROJECTS.get(pid)
                if not proj_record:
                    return self._send_json({"error": "Project not found. Please upload a project first."}, 404)

                build_id = "bld_" + uuid.uuid4().hex[:10]
                with STATE_LOCK:
                    BUILDS[build_id] = {
                        "build_id": build_id,
                        "project_id": pid,
                        "status": "starting",
                        "progress": 5,
                        "stage_text": "Validating source, branding, and KeyAuth configuration...",
                        "logs": ["Starting zero-save ephemeral build pipeline..."],
                        "result": None,
                        "error": None,
                    }
                _start_build_thread(build_id, proj_record, payload)
                return self._send_json({"build_id": build_id})
            except Exception as exc:
                return self._send_json({"error": str(exc)}, 400)

        self._send_json({"error": "Not found"}, 404)


def run_server(host: Optional[str] = None, port: Optional[int] = None) -> None:
    bind_host = host or os.environ.get("HOST", "0.0.0.0")
    bind_port = port if port is not None else int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer((bind_host, bind_port), ZyrexRequestHandler)
    print(f"[ZYREX SRC BUILDER] Running at http://{bind_host}:{bind_port}")
    print(f"[ZYREX SRC BUILDER] SDKs: {SDK_LINE}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.server_close()
    finally:
        _cleanup_all_ephemeral()


if __name__ == "__main__":
    run_server()

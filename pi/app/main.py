import os
import json
import secrets
import time
import logging
import threading
import urllib.parse
from contextlib import asynccontextmanager
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI, UploadFile, File, HTTPException, Form, Body, Depends, Request, APIRouter
from fastapi.responses import StreamingResponse, HTMLResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
import storage_engine as se

security = HTTPBasic()

# ===================================================================
# Auth state — in-memory with coalesced persistence + rotating audit
# (A4: never write the SD card on every request)
# ===================================================================
_AUTH_STATE_DIR = Path("/var/lib/nas")
_AUTH_STATE_FILE = _AUTH_STATE_DIR / "auth_state.json"
_AUTH_AUDIT_FILE = _AUTH_STATE_DIR / "auth_audit.log"

_RATE_LIMIT_WINDOW = 60
_RATE_LIMIT_MAX_FAILS = 10
_RATE_PERSIST_COOLDOWN = 5.0   # coalesce failure persistence to <=1 per 5 s

_AUTH_ATTEMPTS: dict = {}      # ip -> list[(ts, ok)]
_AUTH_LOCK = threading.Lock()
_last_fail_persist = 0.0
_last_success_hour: dict = {}  # ip -> hour (for "first success per hour" audit)

_audit_logger = logging.getLogger("nas_auth")
_audit_logger.setLevel(logging.INFO)
_audit_logger.propagate = False


def _setup_audit_logger():
    try:
        _AUTH_STATE_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    if not _audit_logger.handlers:
        h = RotatingFileHandler(str(_AUTH_AUDIT_FILE), maxBytes=256 * 1024, backupCount=3)
        h.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        _audit_logger.addHandler(h)


def _load_auth_state():
    """Load persisted auth-attempt state from disk (pruned)."""
    global _AUTH_ATTEMPTS
    try:
        if _AUTH_STATE_FILE.exists():
            with open(_AUTH_STATE_FILE, "r") as f:
                data = json.load(f)
            now = time.time()
            _AUTH_ATTEMPTS = {
                ip: [(ts, ok) for ts, ok in attempts if now - ts < _RATE_LIMIT_WINDOW]
                for ip, attempts in data.items()
                if any(now - ts < _RATE_LIMIT_WINDOW for ts, ok in attempts)
            }
    except (json.JSONDecodeError, OSError, IOError):
        _AUTH_ATTEMPTS = {}


def _save_auth_state():
    """Persist auth-attempt state to disk (non-blocking on failure)."""
    try:
        _AUTH_STATE_DIR.mkdir(parents=True, exist_ok=True)
        with _AUTH_LOCK:
            snapshot = {ip: list(attempts) for ip, attempts in _AUTH_ATTEMPTS.items()}
        tmp = str(_AUTH_STATE_FILE) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(snapshot, f)
        os.replace(tmp, _AUTH_STATE_FILE)
    except Exception:
        pass


def _persist_failure_coalesced():
    """Persist rate-limit state at most once per cooldown, in a worker thread."""
    global _last_fail_persist
    now = time.time()
    if now - _last_fail_persist < _RATE_PERSIST_COOLDOWN:
        return
    _last_fail_persist = now
    threading.Thread(target=_save_auth_state, daemon=True).start()


def _check_rate_limit(client_ip: str) -> None:
    now = time.time()
    with _AUTH_LOCK:
        if client_ip not in _AUTH_ATTEMPTS:
            return
        _AUTH_ATTEMPTS[client_ip] = [
            (ts, ok) for ts, ok in _AUTH_ATTEMPTS[client_ip]
            if now - ts < _RATE_LIMIT_WINDOW
        ]
        recent_fails = sum(1 for ts, ok in _AUTH_ATTEMPTS[client_ip] if not ok)
    if recent_fails >= _RATE_LIMIT_MAX_FAILS:
        raise HTTPException(status_code=429, detail="Too Many Failed Auth Requests")


def _record_failure(client_ip: str, username: str = ""):
    now = time.time()
    with _AUTH_LOCK:
        _AUTH_ATTEMPTS.setdefault(client_ip, []).append((now, False))
        _AUTH_ATTEMPTS[client_ip] = [
            (ts, ok) for ts, ok in _AUTH_ATTEMPTS[client_ip]
            if now - ts < _RATE_LIMIT_WINDOW
        ]
    _audit_logger.info("ip=%s user=%r result=FAIL", client_ip, username)
    _persist_failure_coalesced()


def _record_success(client_ip: str, username: str = ""):
    now = time.time()
    # Clear failures for this IP on success (successful auth resets the lockout).
    with _AUTH_LOCK:
        _AUTH_ATTEMPTS.pop(client_ip, None)
    # Log only "first success per IP per hour" (avoid writing every request).
    hour = int(now // 3600)
    if _last_success_hour.get(client_ip) != hour:
        _last_success_hour[client_ip] = hour
        _audit_logger.info("ip=%s user=%r result=OK (first this hour)", client_ip, username)


async def verify_credentials(
    request: Request, credentials: HTTPBasicCredentials = Depends(security)
):
    client_ip = request.client.host if request.client else "unknown"

    _check_rate_limit(client_ip)

    correct_username = os.environ.get("NAS_USERNAME", "")
    correct_password = os.environ.get("NAS_PASSWORD", "")

    # compare on UTF-8 bytes so non-ASCII credentials raise 401, not TypeError
    is_user_ok = secrets.compare_digest(
        credentials.username.encode("utf-8"), correct_username.encode("utf-8")
    )
    is_pass_ok = secrets.compare_digest(
        credentials.password.encode("utf-8"), correct_password.encode("utf-8")
    )

    # never accept blank credentials when the environment file is incomplete
    configured = bool(correct_username and correct_password)
    success = configured and is_user_ok and is_pass_ok
    if success:
        _record_success(client_ip, credentials.username)
    else:
        _record_failure(client_ip, credentials.username)

    if not success:
        raise HTTPException(
            status_code=401,
            detail="Incorrect credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    return credentials.username


_DASHBOARD_HTML: Optional[str] = None


def _cleanup_stale_zip_temps():
    """Delete leftover ZIP tempfiles from a crash during bulk-download."""
    tmp_dir = se.UPLOAD_DIR / "._nas-zip-tmp"
    if not tmp_dir.exists():
        return
    removed = 0
    for f in tmp_dir.iterdir():
        try:
            f.unlink()
            removed += 1
        except OSError:
            pass
    if removed:
        logging.info(f"Cleaned up {removed} stale ZIP tempfile(s)")


@asynccontextmanager
async def lifespan(app):
    _setup_audit_logger()
    _load_auth_state()
    _cleanup_stale_zip_temps()
    await se.prewarm_async()

    global _DASHBOARD_HTML
    html_path = os.path.join(os.path.dirname(__file__), "templates", "index.html")
    try:
        with open(html_path, "r") as f:
            _DASHBOARD_HTML = f.read()
    except OSError:
        _DASHBOARD_HTML = None
    yield
    _save_auth_state()


app = FastAPI(title="NAS", lifespan=lifespan)


@app.exception_handler(se.StorageLockedError)
async def storage_locked_handler(request: Request, exc: se.StorageLockedError):
    return JSONResponse({"error": "storage_locked"}, status_code=503)

# All authenticated routes live on a router with the auth dependency (A6).
# /healthz and /api/logout stay on the app itself (no auth).
router = APIRouter(dependencies=[Depends(verify_credentials)])


@router.get("/", response_class=HTMLResponse)
async def dashboard():
    if _DASHBOARD_HTML is not None:
        return _DASHBOARD_HTML
    html_path = os.path.join(os.path.dirname(__file__), "templates", "index.html")
    if os.path.exists(html_path):
        with open(html_path, "r") as f:
            return f.read()
    return HTMLResponse("<h1>Dashboard template not found</h1>", status_code=500)


@router.get("/api/stats")
async def api_stats():
    return await se.get_storage_stats()


@router.get("/api/files")
async def api_files():
    return await se.list_files("uploads")


@router.get("/api/system")
async def api_system():
    return await se.get_system_kpis()



@router.get("/api/esp-status")
async def api_esp_status():
    """Return ESP hardware telemetry from the daemon's status.json."""
    try:
        st = json.load(open("/run/nas-link/status.json"))
        esp = st.get("esp")
        if esp:
            return esp
    except (OSError, json.JSONDecodeError):
        pass
    return {"error": "ESP status unavailable", "state": "OFFLINE"}

@router.get("/api/info")
async def api_info():
    return await se.get_device_info()


@router.get("/api/transfers")
async def api_transfers():
    return se.get_transfers()


@router.post("/api/upload")
async def api_upload(
    files: List[UploadFile] = File(...),
    relative_paths: Optional[str] = Form(None),
    paths: Optional[str] = Form(None),
):
    results = []
    raw_paths = relative_paths or paths or ""
    rel_paths = raw_paths.split(",") if raw_paths else []

    for i, file in enumerate(files):
        if not file.filename:
            continue
        rp = rel_paths[i] if i < len(rel_paths) else file.filename

        if not se.is_valid_upload_path(rp):
            results.append({"filename": file.filename, "error": "Invalid path"})
            continue

        result = await se.save_upload(file.filename, rp, file.file, file.size or 0)
        results.append(result)

    return {"files": results, "status": "ok"}


def _content_disposition(disposition: str, filename: str) -> str:
    # RFC 5987: ASCII fallback + UTF-8 percent-encoded filename* (A10)
    try:
        ascii_name = filename.encode("ascii", errors="ignore").decode("ascii").replace('"', "")
    except Exception:
        ascii_name = ""
    if not ascii_name:
        ascii_name = "download"
    encoded = urllib.parse.quote(filename, safe="")
    return f'{disposition}; filename="{ascii_name}"; filename*=UTF-8\'\'{encoded}'


@router.get("/api/download/{filename:path}")
async def api_download(filename: str):
    # Starlette already URL-decodes the path; do not unquote again (A10).
    generator = await se.stream_file(filename)
    if generator is None:
        raise HTTPException(status_code=404, detail="File not found")
    mime = await se.get_mime_type(filename)
    return StreamingResponse(
        generator,
        media_type=mime,
        headers={
            "Content-Disposition": _content_disposition("attachment", os.path.basename(filename))
        },
    )


@router.get("/api/view/{filename:path}")
async def api_view(filename: str):
    generator = await se.stream_file(filename)
    if generator is None:
        raise HTTPException(status_code=404, detail="File not found")
    mime = await se.get_mime_type(filename)
    return StreamingResponse(
        generator,
        media_type=mime,
        headers={"Content-Disposition": _content_disposition("inline", os.path.basename(filename))},
    )


@router.post("/api/favorite")
async def api_favorite(body: dict = Body(...)):
    file_path = body.get("file_path", "")
    if not file_path:
        raise HTTPException(status_code=400, detail="file_path is required")
    result = await se.toggle_favorite(file_path)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.post("/api/rename")
async def api_rename(body: dict = Body(...)):
    old_rel = body.get("old_path", "")
    new_name = body.get("new_name", "")
    if not old_rel or not new_name:
        raise HTTPException(status_code=400, detail="old_path and new_name are required")
    if "/" in new_name or "\\" in new_name or new_name in ("..", "."):
        raise HTTPException(status_code=400, detail="Invalid filename")
    result = await se.rename_file(old_rel, new_name)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result


@router.post("/api/tags")
async def api_tags(body: dict = Body(...)):
    file_path = body.get("file_path", "")
    tags = body.get("tags", [])
    if not file_path:
        raise HTTPException(status_code=400, detail="file_path is required")
    result = await se.update_tags(file_path, tags)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.post("/api/bulk-delete")
async def api_bulk_delete(body: dict = Body(...)):
    file_paths = body.get("file_paths", [])
    if not file_paths:
        raise HTTPException(status_code=400, detail="file_paths is required")
    result = await se.bulk_delete(file_paths)
    return result


@router.post("/api/bulk-download")
async def api_bulk_download(body: dict = Body(...)):
    file_paths = body.get("file_paths", [])
    if not file_paths:
        raise HTTPException(status_code=400, detail="file_paths is required")
    stream = await se.stream_zip(file_paths)
    return StreamingResponse(
        stream,
        media_type="application/zip",
        headers={"Content-Disposition": "attachment; filename=nas-bulk-download.zip"},
    )


app.include_router(router)


# ===================================================================
# /healthz — unauthenticated, localhost-only liveness (A6)
# ===================================================================
@app.get("/healthz")
async def healthz(request: Request):
    # F4: never trust a forwarded header for /healthz. Require loopback AND the
    # absence of any X-Forwarded-For header, so a spoofed header (via the Tailscale
    # proxy) can never make a remote client look like localhost.
    if request.headers.get("x-forwarded-for"):
        raise HTTPException(status_code=403, detail="forbidden")
    client = request.client.host if request.client else ""
    if client not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="forbidden")
    if not se.health_ready():
        return JSONResponse({"ok": False, "status": "storage_locked"}, status_code=503)
    return {"ok": True, "status": "healthy"}


# ===================================================================
# /api/logout — unauthenticated; flushes browser Basic-auth cache (A3)
# ===================================================================
@app.get("/api/logout")
async def api_logout():
    return JSONResponse(
        {"ok": True, "status": "logged_out"},
        status_code=401,
        headers={"WWW-Authenticate": "Basic"},
    )

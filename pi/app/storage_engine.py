import os
import json
import asyncio
import threading
import subprocess
import zipfile
import mimetypes
import tempfile
import time
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from fastapi import HTTPException

STORAGE_ROOT = Path("/mnt/storage")
UPLOAD_DIR = STORAGE_ROOT / "uploads"
METADATA_FILE = STORAGE_ROOT / "metadata.json"
ZIP_TMP_DIR = UPLOAD_DIR / "._nas-zip-tmp"      # dedicated zip tempfile dir (cleaned on startup)
PARTIAL_PREFIX = "._nas-part-"                   # upload temp prefix (crash-safe writes)
SMART_JSON_FILE = Path("/run/nas/smart.json")    # written by nas-smart-poll timer
TRANSFER_JSON_FILE = Path("/run/nas/transfer.json")  # live transfer counters (tmpfs)

# Tuned chunk sizes
STREAM_CHUNK = 8 * 1024 * 1024   # 8 MB for big file streaming
UPLOAD_CHUNK = 4 * 1024 * 1024   # 4 MB for upload processing
COPY_CHUNK   = 8 * 1024 * 1024   # 8 MB for zip build

CATEGORY_MAP = {
    "images": {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico"},
    "videos": {".mp4", ".mkv", ".avi", ".mov", ".webm", ".flv", ".wmv"},
    "documents": {".pdf", ".txt", ".md", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".csv", ".odt", ".ods"},
    "archives_code": {".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".py", ".js", ".json", ".html", ".css", ".sh", ".yml", ".yaml", ".xml"},
}

FILE_CACHE_TTL = 60.0  # seconds — safety refresh in case of external out-of-app writes


# ===================================================================
# Storage availability (A5) — the app must never create /mnt/storage
# ===================================================================
def storage_available() -> bool:
    """True only if /mnt/storage is actually mounted and uploads exists."""
    return os.path.ismount("/mnt/storage") and UPLOAD_DIR.is_dir()


class StorageLockedError(Exception):
    """Raised when storage is locked/absent; mapped to 503 {"error":"storage_locked"}."""


def _storage_guard() -> None:
    if not storage_available():
        raise StorageLockedError()


def health_ready() -> bool:
    """True only when storage is mounted AND caches were (re)built after the latest mount."""
    return storage_available() and _READY


# ===================================================================
# Metadata engine — in-memory cache with write-through persistence.
# ===================================================================
_META_LOCK = threading.RLock()
_META_CACHE: Dict[str, dict] = {}
_META_LOADED = False

# F2: storage transition tracking. Caches are only "ready" when they were built
# against the currently-mounted storage. _READY gates /healthz and metadata writes.
_READY = False
_LAST_AVAILABLE = False
_READY_LOCK = threading.Lock()
_STORAGE_MONITOR_STARTED = False


def _fsync_dir(path: Path):
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _load_metadata_disk() -> Dict[str, dict]:
    # NOTE: no mkdir here — never create the storage root on the SD card.
    if not METADATA_FILE.exists():
        return {}
    try:
        with open(METADATA_FILE, "r") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
    except (json.JSONDecodeError, IOError):
        pass
    return {}


def _save_metadata_disk(data: Dict[str, dict]):
    # NOTE: no mkdir here. Caller (metadata mutation) must ensure storage is mounted.
    tmp = str(METADATA_FILE) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, METADATA_FILE)
    _fsync_dir(METADATA_FILE.parent)


def _meta_ensure_loaded():
    global _META_LOADED, _META_CACHE
    if not _META_LOADED:
        if not storage_available():
            return   # F2: never mark loaded when storage is absent
        data = _load_metadata_disk()
        _META_CACHE = dict(data)   # atomic swap, not clear()+update()
        _META_LOADED = True


def _meta_persist_locked():
    _save_metadata_disk(_META_CACHE)


def _meta_mutate(applier):
    # F2: refuse writes when storage absent or caches not ready, so an unloaded
    # empty cache can never overwrite the real metadata.json on disk.
    if not storage_available() or not _READY:
        raise StorageLockedError()
    with _META_LOCK:
        result = applier(_META_CACHE)
        _meta_persist_locked()
        return result


async def _meta_mutate_async(applier):
    return await asyncio.to_thread(_meta_mutate, applier)


def _meta_snapshot() -> Dict[str, dict]:
    with _META_LOCK:
        _meta_ensure_loaded()
        return dict(_META_CACHE)   # shallow copy so readers never see a mutating dict


# ===================================================================
# Storage transition handling (F2)
# ===================================================================
def _invalidate_caches_for_unavailable():
    """Present->absent: mark caches not-ready and clear them."""
    global _META_LOADED, _META_CACHE, _READY, _FILE_CACHE, _FILE_CACHE_TS, _STATS_CACHE
    with _META_LOCK:
        _META_LOADED = False
        _META_CACHE = {}
    with _FILE_LOCK:
        _FILE_CACHE = {}
        _FILE_CACHE_TS = 0.0
        _STATS_CACHE = ({"images": 0, "videos": 0, "documents": 0, "archives_code": 0, "others": 0}, 0)
    _READY = False


def _rebuild_all_caches():
    """Reload metadata + rebuild file cache/stats, then mark ready."""
    global _META_LOADED, _META_CACHE, _READY
    with _META_LOCK:
        _META_CACHE = dict(_load_metadata_disk())
        _META_LOADED = True
    with _FILE_LOCK:
        _rebuild_file_cache_locked()
    _disk_stats_now()
    _READY = True


def _check_storage_transition() -> str:
    """Detect absent<->present transitions (called only by the monitor thread)."""
    global _LAST_AVAILABLE, _READY
    avail = storage_available()
    with _READY_LOCK:
        if avail and not _LAST_AVAILABLE:
            _LAST_AVAILABLE = True
            _READY = False
            return "became-available"
        if not avail and _LAST_AVAILABLE:
            _LAST_AVAILABLE = False
            _invalidate_caches_for_unavailable()
            return "became-unavailable"
        _LAST_AVAILABLE = avail
    return "unchanged"


def _storage_monitor_loop():
    while True:
        time.sleep(2.0)
        try:
            if _check_storage_transition() == "became-available":
                _rebuild_all_caches()
        except Exception:
            pass


def _start_storage_monitor():
    global _STORAGE_MONITOR_STARTED
    with _READY_LOCK:
        if _STORAGE_MONITOR_STARTED:
            return
        _STORAGE_MONITOR_STARTED = True
    threading.Thread(target=_storage_monitor_loop, daemon=True, name="storage-monitor").start()


# ===================================================================
# File listing cache — atomic-swap snapshot, never mutated in place
# ===================================================================
_FILE_LOCK = threading.Lock()
_FILE_CACHE: Dict[str, dict] = {}
_FILE_CACHE_TS = 0.0
# Derived stats (category sizes + count) cached alongside the file cache (O(1) reads)
_STATS_CACHE = ({"images": 0, "videos": 0, "documents": 0, "archives_code": 0, "others": 0}, 0)


def _categorize(name: str) -> str:
    ext = os.path.splitext(name)[1].lower()
    for cname, exts in CATEGORY_MAP.items():
        if ext in exts:
            return cname
    return "others"


def _should_skip_listing(name: str, is_dir: bool = False) -> bool:
    """Skip upload temp files and the zip tmp dir from the listing."""
    if not is_dir and name.startswith(PARTIAL_PREFIX):
        return True
    return False


def _walk_uploads():
    """Walk uploads dir once, returning (cache, category_sizes, count)."""
    cache: Dict[str, dict] = {}
    cat_sizes = {"images": 0, "videos": 0, "documents": 0, "archives_code": 0, "others": 0}
    count = 0
    if UPLOAD_DIR.exists():
        for root, dirs, files in os.walk(str(UPLOAD_DIR)):
            dirs[:] = [d for d in dirs if d != ZIP_TMP_DIR.name]
            for fname in files:
                if fname.startswith(PARTIAL_PREFIX):
                    continue
                fp = os.path.join(root, fname)
                try:
                    st = os.stat(fp)
                except OSError:
                    continue
                rel = os.path.relpath(fp, str(UPLOAD_DIR))
                cache[rel] = {
                    "name": fname,
                    "size": st.st_size,
                    "size_mb": round(st.st_size / (1024 * 1024), 2),
                    "modified": st.st_mtime,
                }
                cat_sizes[_categorize(fname)] += st.st_size
                count += 1
    return cache, cat_sizes, count


def _rebuild_file_cache_locked():
    """Build a brand-new dict and swap it in atomically (never clear in place)."""
    global _FILE_CACHE, _FILE_CACHE_TS, _STATS_CACHE
    # Mark rebuild in progress *before* the slow walk so concurrent callers
    # see a fresh timestamp and don't trigger a second overlapping rebuild.
    _FILE_CACHE_TS = time.monotonic()
    _FILE_CACHE, cat_sizes, count = _walk_uploads()
    _STATS_CACHE = (cat_sizes, count)
    _FILE_CACHE_TS = time.monotonic()


def _file_cache_snapshot() -> Dict[str, dict]:
    """Return a stable reference; the dict is immutable after swap."""
    return _FILE_CACHE


def _maybe_rebuild_file_cache():
    """Rebuild only if TTL expired. MUST be called from a worker thread."""
    if time.monotonic() - _FILE_CACHE_TS > FILE_CACHE_TTL:
        with _FILE_LOCK:
            if time.monotonic() - _FILE_CACHE_TS > FILE_CACHE_TTL:
                _rebuild_file_cache_locked()


async def _refresh_file_cache_async():
    """Non-blocking: serve stale snapshot, rebuild in a thread if stale."""
    await asyncio.to_thread(_maybe_rebuild_file_cache)


def _apply_file_cache_mutations(ops):
    """Apply a batch of (rel, info_or_None) mutations atomically, updating stats."""
    global _FILE_CACHE, _FILE_CACHE_TS, _STATS_CACHE
    with _FILE_LOCK:
        new = dict(_FILE_CACHE)
        cat_sizes = dict(_STATS_CACHE[0])
        count = _STATS_CACHE[1]
        for rel, info in ops:
            old = new.get(rel)
            if old is not None:
                cat_sizes[_categorize(old["name"])] -= old["size"]
                count -= 1
            if info is None:
                new.pop(rel, None)
            else:
                new[rel] = info
                cat_sizes[_categorize(info["name"])] += info["size"]
                count += 1
        _FILE_CACHE = new
        _STATS_CACHE = (cat_sizes, count)
        _FILE_CACHE_TS = time.monotonic()


def _update_file_cache(rel: str, info: Optional[dict]):
    """Incrementally add/update (info) or remove (info=None) one entry."""
    _apply_file_cache_mutations([(rel, info)])


def _cleanup_partials():
    """Delete stale upload temp files left by a crash or interrupted upload."""
    if not UPLOAD_DIR.exists():
        return
    removed = 0
    for root, dirs, files in os.walk(str(UPLOAD_DIR)):
        dirs[:] = [d for d in dirs if d != ZIP_TMP_DIR.name]
        for fname in files:
            if fname.startswith(PARTIAL_PREFIX):
                try:
                    os.unlink(os.path.join(root, fname))
                    removed += 1
                except OSError:
                    pass
    return removed


def prewarm():
    """Warm all in-memory caches. Runs in a worker thread (never the event loop)."""
    global _LAST_AVAILABLE, _READY
    _cleanup_partials()
    if ZIP_TMP_DIR.exists():
        for f in ZIP_TMP_DIR.iterdir():
            try:
                f.unlink()
            except OSError:
                pass
    _start_transfer_flusher()
    _start_storage_monitor()
    _LAST_AVAILABLE = storage_available()
    if storage_available():
        _rebuild_all_caches()
    else:
        _READY = False
    _disk_stats_now()


async def prewarm_async():
    await asyncio.to_thread(prewarm)


# ===================================================================
# Disk stats cache — statvfs cached, refreshable
# ===================================================================
_DISK_STATS_TTL = 3.0
_disk_stats = {"ts": 0.0, "total": 0, "free": 0}


def _disk_stats_cached() -> tuple:
    now = time.monotonic()
    if now - _disk_stats["ts"] > _DISK_STATS_TTL:
        stat = os.statvfs(str(STORAGE_ROOT))
        total = stat.f_blocks * stat.f_frsize
        free = stat.f_bavail * stat.f_frsize
        _disk_stats["ts"] = now
        _disk_stats["total"] = total
        _disk_stats["free"] = free
    return _disk_stats["total"], _disk_stats["free"]


def _disk_stats_now():
    _disk_stats["ts"] = 0.0
    return _disk_stats_cached()


# ===================================================================
# Path safety
# ===================================================================
def resolve_safe_path(relative_path: str, root: Path = None) -> Path:
    if root is None:
        root = UPLOAD_DIR
    try:
        target = (root / relative_path).resolve()
    except (ValueError, RuntimeError):
        raise HTTPException(status_code=400, detail="Invalid path")
    resolved_root = root.resolve()
    try:
        target.relative_to(resolved_root)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid path: traversal attempt detected")
    return target


def is_valid_upload_path(rel_path: str) -> bool:
    normalized = os.path.normpath(rel_path)
    if normalized.startswith("..") or os.path.isabs(rel_path):
        return False
    return True


# ===================================================================
# Stats — computed straight from the in-memory listing snapshot
# ===================================================================
def _stats_from_file_cache() -> tuple:
    """Return cached category sizes + file count (O(1), updated on mutation)."""
    return _STATS_CACHE


async def get_storage_stats() -> dict:
    _storage_guard()
    snapshot = _file_cache_snapshot()
    await _refresh_file_cache_async()   # non-blocking background refresh if stale
    total, free = _disk_stats_cached()
    used = total - free
    percent = round((used / total) * 100, 1) if total > 0 else 0

    category_sizes, file_count = _stats_from_file_cache()

    return {
        "total": total,
        "used": used,
        "available": free,
        "total_gb": round(total / (1024**3), 2),
        "used_gb": round(used / (1024**3), 2),
        "available_gb": round(free / (1024**3), 2),
        "percent": percent,
        "quota_warning": percent >= 90,
        "file_count": file_count,
        "categories": {
            k: {"bytes": v, "gb": round(v / (1024**3), 2)}
            for k, v in category_sizes.items()
        },
    }


# ===================================================================
# File listing — merged from two in-memory caches, zero disk access
# ===================================================================
async def list_files(directory: str = "uploads") -> List[dict]:
    _storage_guard()

    listing = _file_cache_snapshot()
    await _refresh_file_cache_async()   # non-blocking background refresh if stale
    meta = _meta_snapshot()

    results = []
    for rel, info in listing.items():
        m = meta.get(rel, {})
        results.append({
            "name": info["name"],
            "relative_path": rel,
            "size": info["size"],
            "size_mb": info["size_mb"],
            "modified": info["modified"],
            "is_favorite": m.get("is_favorite", False),
            "tags": m.get("tags", []),
            "upload_speed_mbps": m.get("upload_speed_mbps", 0),
            "upload_datetime": m.get("upload_datetime", None),
        })
    results.sort(key=lambda x: x["modified"], reverse=True)
    return results


# ===================================================================
# Upload — crash-safe: temp file + fsync + atomic rename + fsync dir
# ===================================================================
async def save_upload(filename: str, relative_path: str, file_reader, file_size: int = 0) -> dict:
    _storage_guard()

    total, free = _disk_stats_cached()
    usage_pct = ((total - free) / total) * 100 if total > 0 else 0

    if file_size > 0 and free < file_size:
        raise HTTPException(status_code=507, detail="Insufficient Storage Space")
    if usage_pct > 95:
        raise HTTPException(status_code=507, detail="Insufficient Storage Space")

    safe_path = relative_path.lstrip("/")
    filepath = UPLOAD_DIR / safe_path
    # F6: validate containment BEFORE any mkdir, so a traversal path can never
    # create a directory outside UPLOAD_DIR.
    resolve_safe_path(safe_path)

    parts = safe_path.split("/") if safe_path else []
    parent_dir = UPLOAD_DIR
    if parts and len(parts) > 1:
        parent_dir = UPLOAD_DIR / "/".join(parts[:-1])
    if not parent_dir.exists():
        parent_dir.mkdir(parents=True, exist_ok=True)

    upload_start = time.monotonic()

    def _write():
        written = 0
        buf = bytearray(UPLOAD_CHUNK)
        view = memoryview(buf)
        tmp_path = None
        fd = None
        try:
            # Write to a temp name in the SAME directory, then atomically rename.
            # Overwrite of an existing final name is intentional (silent replace).
            fd, tmp_name = tempfile.mkstemp(dir=str(parent_dir), prefix=PARTIAL_PREFIX)
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb", buffering=0) as f:
                fd = None
                while True:
                    n = file_reader.readinto(view)
                    if not n:
                        break
                    f.write(view[:n])
                    written += n
                    _record_transfer("up", n)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, filepath)
            tmp_path = None
            _fsync_dir(parent_dir)
        except BaseException:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise
        return written

    with _TRANSFER_LOCK:
        _transfer["active_uploads"] += 1
    try:
        written = await asyncio.to_thread(_write)
    finally:
        with _TRANSFER_LOCK:
            _transfer["active_uploads"] -= 1

    elapsed = time.monotonic() - upload_start
    speed_mbps = round((written / (1024 * 1024)) / elapsed, 2) if elapsed > 0 else 0

    rel = str(filepath.relative_to(UPLOAD_DIR)) if str(filepath).startswith(str(UPLOAD_DIR)) else safe_path

    def _apply(m):
        m[rel] = {
            "filename": filepath.name,
            "relative_path": rel,
            "size": written,
            "upload_datetime": datetime.now(timezone.utc).isoformat(),
            "upload_speed_mbps": speed_mbps,
            "is_favorite": False,
            "tags": [],
        }

    result = await _meta_mutate_async(_apply)

    _update_file_cache(rel, {
        "name": filepath.name,
        "size": written,
        "size_mb": round(written / (1024 * 1024), 2),
        "modified": time.time(),
    })

    return {
        "filepath": str(filepath),
        "relative_path": rel,
        "size": written,
        "speed_mbps": speed_mbps,
        "elapsed_sec": round(elapsed, 2),
    }


# ===================================================================
# Streaming — 8MB readinto chunks
# ===================================================================
async def stream_file(filename: str) -> Optional[Any]:
    _storage_guard()
    target = resolve_safe_path(filename)
    if not target.is_file():
        return None

    async def _generator():
        buf = bytearray(STREAM_CHUNK)
        view = memoryview(buf)
        with _TRANSFER_LOCK:
            _transfer["active_downloads"] += 1
        try:
            with open(target, "rb", buffering=0) as f:
                while True:
                    n = await asyncio.to_thread(f.readinto, view)
                    if not n:
                        break
                    _record_transfer("down", n)
                    yield view[:n].tobytes()
        finally:
            with _TRANSFER_LOCK:
                _transfer["active_downloads"] -= 1

    return _generator()


async def get_mime_type(filename: str) -> str:
    mime, _ = mimetypes.guess_type(filename)
    return mime or "application/octet-stream"


# ===================================================================
# Delete — disk file + metadata cache + listing cache (incremental)
# ===================================================================
async def delete_file(filename: str) -> bool:
    _storage_guard()
    target = resolve_safe_path(filename)

    def _op():
        if not target.is_file():
            return False
        os.remove(target)
        d = target.parent
        while d != UPLOAD_DIR and str(d).startswith(str(UPLOAD_DIR)):
            try:
                if not any(d.iterdir()):
                    os.rmdir(d)
                else:
                    break
            except OSError:
                break
            d = d.parent
        return True

    done = await asyncio.to_thread(_op)
    if done:
        rel = str(target.relative_to(UPLOAD_DIR))

        def _remove(m):
            m.pop(rel, None)

        await _meta_mutate_async(_remove)
        _update_file_cache(rel, None)
    return done


# ===================================================================
# Favorites / tags — cache mutation + write-through
# ===================================================================
async def toggle_favorite(file_path: str) -> dict:
    _storage_guard()
    def _apply(m):
        if file_path not in m:
            return {"error": "file not found in metadata"}
        m[file_path]["is_favorite"] = not m[file_path].get("is_favorite", False)
        return {"relative_path": file_path, "is_favorite": m[file_path]["is_favorite"]}

    result = await _meta_mutate_async(_apply)
    return result


async def update_tags(file_path: str, tags: List[str]) -> dict:
    _storage_guard()
    def _apply(m):
        if file_path not in m:
            return {"error": "file not found in metadata"}
        m[file_path]["tags"] = [t for t in tags if t.strip()]
        return {"relative_path": file_path, "tags": m[file_path]["tags"]}

    result = await _meta_mutate_async(_apply)
    return result


# ===================================================================
# Rename — atomic disk rename + metadata update + cache update
# ===================================================================
async def rename_file(old_rel: str, new_name: str) -> dict:
    _storage_guard()
    old_target = resolve_safe_path(old_rel)
    if not old_target.is_file():
        return {"error": "source file not found"}

    new_target = old_target.parent / new_name
    try:
        new_target.resolve().relative_to(UPLOAD_DIR.resolve())
    except ValueError:
        return {"error": "Invalid filename: traversal attempt detected"}

    if new_target.exists():
        return {"error": "a file with that name already exists"}

    def _op():
        os.rename(old_target, new_target)

    await asyncio.to_thread(_op)

    old_key = str(old_target.relative_to(UPLOAD_DIR))
    new_rel = str(new_target.relative_to(UPLOAD_DIR))

    def _apply(m):
        if old_key in m:
            entry = m.pop(old_key)
            entry["filename"] = new_name
            entry["relative_path"] = new_rel
            m[new_rel] = entry

    result = await _meta_mutate_async(_apply)

    with _FILE_LOCK:
        old_info = _FILE_CACHE.get(old_key)
    if old_info is not None:
        _apply_file_cache_mutations([
            (old_key, None),
            (new_rel, {
                "name": new_name,
                "size": old_info["size"],
                "size_mb": old_info["size_mb"],
                "modified": old_info["modified"],
            }),
        ])

    return {"old_path": old_key, "new_path": new_rel, "new_name": new_name}


# ===================================================================
# Bulk delete — fail-closed validation + metadata bulk-update + refresh
# ===================================================================
async def bulk_delete(file_paths: List[str]) -> dict:
    _storage_guard()
    validated = []
    for fp in file_paths:
        target = resolve_safe_path(fp)
        validated.append((fp, target))

    def _op():
        deleted = []
        failed = []
        for fp, target in validated:
            try:
                if target.is_file():
                    os.remove(target)
                    deleted.append(fp)
                else:
                    failed.append(fp)
            except OSError:
                failed.append(fp)
        return deleted, failed

    deleted, failed = await asyncio.to_thread(_op)
    if deleted:
        def _apply(m):
            for fp in deleted:
                m.pop(fp, None)
        await _meta_mutate_async(_apply)
        _apply_file_cache_mutations([(fp, None) for fp in deleted])

    return {"deleted": deleted, "failed": failed}


# ===================================================================
# ZIP streaming — disk-backed temp, deflate level 1 (fast), 8MB chunks
# ===================================================================
async def stream_zip(file_paths: List[str]):
    _storage_guard()
    validated = []
    for fp in file_paths:
        target = resolve_safe_path(fp)
        validated.append((fp, target))

    ZIP_TMP_DIR.mkdir(parents=True, exist_ok=True)

    def _build_zip():
        tmpfile = tempfile.NamedTemporaryFile(dir=str(ZIP_TMP_DIR), delete=False, suffix=".zip")
        with zipfile.ZipFile(tmpfile, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
            for fp, target in validated:
                if target.is_file():
                    zf.write(target, arcname=fp)
        tmpfile.flush()
        return tmpfile.name

    tmp_path = await asyncio.to_thread(_build_zip)

    async def _stream():
        try:
            buf = bytearray(COPY_CHUNK)
            view = memoryview(buf)
            with open(tmp_path, "rb", buffering=0) as f:
                while True:
                    n = await asyncio.to_thread(f.readinto, view)
                    if not n:
                        break
                    _record_transfer("down", n)
                    yield view[:n].tobytes()
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    return _stream()


# ===================================================================
# Transfer counters (A8) — written to /run/nas/transfer.json (tmpfs)
# ===================================================================
_TRANSFER_LOCK = threading.Lock()
_transfer = {
    "active_uploads": 0,
    "active_downloads": 0,
    "up_bytes_1s": 0,
    "down_bytes_1s": 0,
    "up_bps_last": 0,
    "down_bps_last": 0,
    "up_total": 0,
    "down_total": 0,
}
_TRANSFER_FLUSHER_STARTED = False


def _record_transfer(direction: str, nbytes: int):
    with _TRANSFER_LOCK:
        if direction == "up":
            _transfer["up_bytes_1s"] += nbytes
            _transfer["up_total"] += nbytes
        else:
            _transfer["down_bytes_1s"] += nbytes
            _transfer["down_total"] += nbytes


def _write_transfer_json(payload: dict):
    try:
        tmp = str(TRANSFER_JSON_FILE) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(payload, f)
        os.replace(tmp, TRANSFER_JSON_FILE)
    except OSError:
        pass


def _transfer_flusher_loop():
    was_active = False
    while True:
        time.sleep(1.0)
        with _TRANSFER_LOCK:
            up_rate = _transfer["up_bytes_1s"]
            down_rate = _transfer["down_bytes_1s"]
            _transfer["up_bps_last"] = up_rate
            _transfer["down_bps_last"] = down_rate
            _transfer["up_bytes_1s"] = 0
            _transfer["down_bytes_1s"] = 0
            payload = {
                "ts": int(time.time()),
                "active_uploads": _transfer["active_uploads"],
                "active_downloads": _transfer["active_downloads"],
                "up_bps": up_rate,
                "down_bps": down_rate,
                "up_total_bytes": _transfer["up_total"],
                "down_total_bytes": _transfer["down_total"],
            }
            active = payload["active_uploads"] > 0 or payload["active_downloads"] > 0
        # write while active, and one final zeros frame when going idle
        if active or up_rate or down_rate or was_active:
            _write_transfer_json(payload)
        was_active = active


def _start_transfer_flusher():
    global _TRANSFER_FLUSHER_STARTED
    with _TRANSFER_LOCK:
        if _TRANSFER_FLUSHER_STARTED:
            return
        _TRANSFER_FLUSHER_STARTED = True
    threading.Thread(target=_transfer_flusher_loop, daemon=True, name="transfer-flusher").start()


def get_transfers() -> dict:
    with _TRANSFER_LOCK:
        return {
            "active_uploads": _transfer["active_uploads"],
            "active_downloads": _transfer["active_downloads"],
            "up_bps": _transfer["up_bps_last"],
            "down_bps": _transfer["down_bps_last"],
            "up_total_bytes": _transfer["up_total"],
            "down_total_bytes": _transfer["down_total"],
        }


# ===================================================================
# System KPIs — SMART read from /run/nas/smart.json (no privileged calls), subprocess (A9)
# ===================================================================
def _read_file(path: str) -> str:
    try:
        with open(path) as f:
            return f.read().strip()
    except (OSError, IOError):
        return ""


def _run_cmd(args: List[str], timeout: float = 2.0) -> str:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception:
        return ""


def _read_smart_json() -> dict:
    try:
        return json.loads(SMART_JSON_FILE.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


# CPU percent computed from /proc/stat deltas (A8)
_CPU_PREV = {"ts": 0.0, "idle": 0, "total": 0}
_CPU_LOCK = threading.Lock()


def _cpu_percent() -> float:
    try:
        parts = _read_file("/proc/stat").splitlines()[0].split()
        if len(parts) < 5:
            return 0.0
        idle = int(parts[4])
        total = sum(int(x) for x in parts[1:])
        with _CPU_LOCK:
            prev = _CPU_PREV
            if prev["ts"] == 0.0:
                prev["ts"] = time.monotonic()
                prev["idle"] = idle
                prev["total"] = total
                return 0.0
            dt = time.monotonic() - prev["ts"]
            didle = idle - prev["idle"]
            dtotal = total - prev["total"]
            prev["ts"] = time.monotonic()
            prev["idle"] = idle
            prev["total"] = total
            if dtotal <= 0:
                return 0.0
            return round((1.0 - didle / dtotal) * 100.0, 1)
    except (OSError, ValueError):
        return 0.0


_SYSTEM_CACHE = {"ts": 0.0, "data": {}}
_SYSTEM_CACHE_TTL = 5.0   # A8: cache /api/system for 5 s


def _gather_system_kpis() -> dict:
    temp_c = None
    temp_raw = _run_cmd(["/usr/bin/vcgencmd", "measure_temp"])
    if temp_raw:
        try:
            temp_c = float(temp_raw.replace("temp=", "").replace("'C", ""))
        except ValueError:
            pass
    if temp_c is None:
        tz = _read_file("/sys/class/thermal/thermal_zone0/temp")
        if tz:
            try:
                temp_c = round(int(tz) / 1000, 1)
            except ValueError:
                pass

    freq_hz = _read_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
    freq_mhz = round(int(freq_hz) / 1000) if freq_hz else 0
    governor = _read_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    cores = os.cpu_count() or 1

    loadavg = _read_file("/proc/loadavg")
    load_parts = loadavg.split() if loadavg else []
    load_1m = float(load_parts[0]) if load_parts else 0
    load_5m = float(load_parts[1]) if len(load_parts) > 1 else 0
    load_15m = float(load_parts[2]) if len(load_parts) > 2 else 0

    mem = {}
    with open("/proc/meminfo") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                mem[parts[0].rstrip(":")] = int(parts[1])
    mem_total_mb = round(mem.get("MemTotal", 0) / 1024)
    mem_avail_mb = round(mem.get("MemAvailable", 0) / 1024)
    mem_used_mb = mem_total_mb - mem_avail_mb
    mem_percent = round((mem_used_mb / mem_total_mb) * 100, 1) if mem_total_mb > 0 else 0
    swap_total_mb = round(mem.get("SwapTotal", 0) / 1024)
    swap_free_mb = round(mem.get("SwapFree", 0) / 1024)
    swap_used_mb = swap_total_mb - swap_free_mb

    uptime_raw = _read_file("/proc/uptime")
    uptime_sec = float(uptime_raw.split()[0]) if uptime_raw else 0
    days = int(uptime_sec // 86400)
    hours = int((uptime_sec % 86400) // 3600)
    mins = int((uptime_sec % 3600) // 60)
    uptime_str = f"{days}d {hours}h {mins}m"

    throttle_raw = _run_cmd(["/usr/bin/vcgencmd", "get_throttled"])
    throttle_hex = "0x0"
    if throttle_raw:
        for part in throttle_raw.split("="):
            if part.startswith("0x"):
                throttle_hex = part
                break
    try:
        throttle_val = int(throttle_hex, 16)
    except ValueError:
        throttle_val = 0

    throttle_flags = {
        "under_voltage_now": bool(throttle_val & (1 << 0)),
        "freq_capped_now": bool(throttle_val & (1 << 1)),
        "throttled_now": bool(throttle_val & (1 << 2)),
        "soft_temp_now": bool(throttle_val & (1 << 3)),
        "under_voltage_ever": bool(throttle_val & (1 << 16)),
        "freq_capped_ever": bool(throttle_val & (1 << 17)),
        "throttled_ever": bool(throttle_val & (1 << 18)),
        "soft_temp_ever": bool(throttle_val & (1 << 19)),
        "raw": throttle_hex,
    }

    net = {}
    try:
        for iface in os.listdir("/sys/class/net"):
            if iface == "lo":
                continue
            state = _read_file(f"/sys/class/net/{iface}/operstate")
            mac = _read_file(f"/sys/class/net/{iface}/address")
            net[iface] = {"state": state, "mac": mac}
    except OSError:
        pass

    smart = _read_smart_json()
    smart_status = smart.get("status", "unknown")

    return {
        "cpu_temp_c": temp_c,
        "cpu_freq_mhz": freq_mhz,
        "cpu_governor": governor,
        "cpu_cores": cores,
        "cpu_percent": _cpu_percent(),
        "load_1m": load_1m,
        "load_5m": load_5m,
        "load_15m": load_15m,
        "mem_total_mb": mem_total_mb,
        "mem_used_mb": mem_used_mb,
        "mem_avail_mb": mem_avail_mb,
        "mem_percent": mem_percent,
        "swap_total_mb": swap_total_mb,
        "swap_used_mb": swap_used_mb,
        "uptime_seconds": int(uptime_sec),
        "uptime_str": uptime_str,
        "throttle": throttle_flags,
        "network": net,
        "smart_status": smart_status,
        "smart_temp_c": smart.get("temp_c"),
        "smart_power_on_hours": smart.get("power_on_hours"),
    }


async def get_system_kpis() -> dict:
    now = time.monotonic()
    if now - _SYSTEM_CACHE["ts"] < _SYSTEM_CACHE_TTL and _SYSTEM_CACHE["data"]:
        return _SYSTEM_CACHE["data"]
    data = await asyncio.to_thread(_gather_system_kpis)
    _SYSTEM_CACHE["ts"] = time.monotonic()
    _SYSTEM_CACHE["data"] = data
    return data


# Tailscale IP/DNS cached for 60 s (A9)
_TS_CACHE = {"ts": 0.0, "ip": "", "dns": ""}


def _tailscale_info() -> tuple:
    now = time.monotonic()
    if now - _TS_CACHE["ts"] < 60.0 and (_TS_CACHE["ip"] or _TS_CACHE["dns"]):
        return _TS_CACHE["ip"], _TS_CACHE["dns"]
    ip = _run_cmd(["/usr/bin/tailscale", "ip", "-4"])
    dns = ""
    status = _run_cmd(["/usr/bin/tailscale", "status", "--json"], timeout=3.0)
    if status:
        try:
            d = json.loads(status)
            dns = d.get("Self", {}).get("DNSName", "").rstrip(".")
        except (ValueError, json.JSONDecodeError):
            pass
    _TS_CACHE["ts"] = time.monotonic()
    _TS_CACHE["ip"] = ip
    _TS_CACHE["dns"] = dns
    return ip, dns


def _gather_device_info() -> dict:
    model = _read_file("/proc/device-tree/model").replace(chr(0x00), "")
    if not model:
        model = "Unknown"
    uname = os.uname()

    smart = _read_smart_json()
    disk_model = smart.get("model", "")
    disk_serial = smart.get("serial", "")

    disk_size_gb = 0
    try:
        sz = _read_file("/sys/block/sda/size")
        if sz:
            disk_size_gb = round(int(sz) * 512 / (1024**3))
    except (ValueError, OSError):
        pass

    os_raw = _read_file("/etc/os-release")
    os_pretty = ""
    for line in os_raw.split(chr(10)):
        if line.startswith("PRETTY_NAME="):
            os_pretty = line.split("=", 1)[1].strip().strip('"')
            break

    ip_wifi = ""
    ip_eth = ""
    for iface in ["wlan0", "eth0"]:
        ip_raw = _run_cmd(["/usr/sbin/ip", "-4", "addr", "show", iface])
        if ip_raw and "inet " in ip_raw:
            for line in ip_raw.splitlines():
                if "inet " in line:
                    ip_wifi_or_eth = line.split("inet ")[1].split("/")[0].strip()
                    if iface == "wlan0":
                        ip_wifi = ip_wifi_or_eth
                    else:
                        ip_eth = ip_wifi_or_eth

    ip_ts, ts_dns = _tailscale_info()

    return {
        "device_model": model,
        "kernel": uname.release,
        "arch": uname.machine,
        "os": os_pretty,
        "hostname": uname.nodename,
        "disk_model": disk_model,
        "disk_serial": disk_serial,
        "disk_size_gb": disk_size_gb,
        "ip_wifi": ip_wifi,
        "ip_ethernet": ip_eth,
        "ip_tailscale": ip_ts,
        "tailscale_dns": ts_dns,
        "username": os.environ.get("NAS_USERNAME", ""),
    }


async def get_device_info() -> dict:
    return await asyncio.to_thread(_gather_device_info)

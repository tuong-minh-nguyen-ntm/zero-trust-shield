"""Zero-Trust Shield Standalone Local Daemon (127.0.0.1:4175).

Runs independently on macOS (Personal & Enterprise modes) and serves:
- Real-Time macOS folder protection (Downloads, Desktop, USB, LaunchAgents)
- 4-Engine file scanner (ClamAV + YARA + Isolated Document Guard + Exfil Intent Analyzer)
- Quarantine Vault + Sanitized Release + Hash-Chain Audit Log
- AI Workroom HTTP Gate integration
"""
from __future__ import annotations

import os
import sys
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engines import clamav_engine, yara_engine
from quarantine import ShieldStore
from watcher import RealtimeWatcher

store = ShieldStore()
watcher = RealtimeWatcher(store)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if os.environ.get("ZTS_DISABLE_WATCHER") != "1":
        watcher.start()
    yield
    watcher.stop()


app = FastAPI(title="Zero-Trust Shield Daemon", version="1.0.0", lifespan=lifespan)


class ScanPathReq(BaseModel):
    path: str = Field(..., min_length=1)
    filename: str | None = None
    source: str = "api_scan_path"
    quarantine_move: bool = False


class ReleaseReq(BaseModel):
    mode: str = Field(default="sanitized")
    confirm: str = Field(default="")


class AllowlistReq(BaseModel):
    sha256: str = Field(..., min_length=16, max_length=128)
    note: str = Field(default="")


class WatcherToggleReq(BaseModel):
    enabled: bool


@app.get("/v1/shield/status")
async def shield_status() -> dict[str, Any]:
    locked = store.list_scans(status="locked", limit=500)
    all_scans = store.list_scans(limit=500)
    return {
        "status": "ok",
        "mode": os.environ.get("ZTS_MODE", "personal"),
        "realtime_watcher": {
            "enabled": watcher.enabled,
            "watch_dirs": [str(d) for d in watcher.watch_dirs],
            "last_event": watcher.last_event,
        },
        "engines": {
            "clamav": clamav_engine.get_status(),
            "yara": yara_engine.get_status(),
            "doc_guard": {"installed": True, "isolated_worker": True, "max_mb": 25},
        },
        "counts": {
            "total_scans": len(all_scans),
            "locked": len(locked),
        },
    }


@app.post("/v1/shield/watcher")
async def shield_toggle_watcher(body: WatcherToggleReq) -> dict[str, Any]:
    if body.enabled:
        watcher.start()
    else:
        watcher.stop()
    return {"enabled": watcher.enabled}


@app.post("/v1/shield/scan-path")
async def shield_scan_path(body: ScanPathReq) -> dict[str, Any]:
    p = Path(body.path).expanduser()
    if not p.is_file():
        raise HTTPException(404, f"File not found: {p}")
    return store.evaluate_file(
        p,
        filename=body.filename or p.name,
        source=body.source,
        quarantine_move=body.quarantine_move,
    )


@app.post("/v1/shield/scan-upload")
async def shield_scan_upload(file: UploadFile = File(...), source: str = Query(default="upload")) -> dict[str, Any]:
    data = await file.read()
    fname = Path(file.filename or "uploaded.bin").name
    suffix = Path(fname).suffix
    with tempfile.NamedTemporaryFile(prefix="zts_up_", suffix=suffix, delete=False) as tmp:
        tmp.write(data)
        tmp_path = Path(tmp.name)
    try:
        return store.evaluate_file(tmp_path, filename=fname, source=source, quarantine_move=False)
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass


@app.get("/v1/shield/quarantine")
async def shield_list_quarantine(status: str | None = None, limit: int = 100) -> dict[str, Any]:
    return {"items": store.list_scans(status=status, limit=limit)}


@app.get("/v1/shield/quarantine/{scan_id}")
async def shield_get_quarantine(scan_id: str) -> dict[str, Any]:
    rec = store.get_scan(scan_id)
    if not rec:
        raise HTTPException(404, "Scan not found")
    return rec


@app.get("/v1/shield/quarantine/{scan_id}/report.md", response_class=PlainTextResponse)
async def shield_get_report_md(scan_id: str) -> str:
    rec = store.get_scan(scan_id)
    if not rec:
        raise HTTPException(404, "Scan not found")
    return rec.get("warning_md") or "# CLEAN\nKhông phát hiện mối đe doạ nào."


@app.post("/v1/shield/quarantine/{scan_id}/release")
async def shield_release(scan_id: str, body: ReleaseReq):
    try:
        res = store.release_scan(scan_id, mode=body.mode, confirm=body.confirm)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    return res


@app.get("/v1/shield/quarantine/{scan_id}/download-sanitized")
async def shield_download_sanitized(scan_id: str):
    rec = store.get_scan(scan_id)
    if not rec or not rec.get("sanitized_path") or not Path(rec["sanitized_path"]).is_file():
        raise HTTPException(404, "Sanitized copy not found")
    return FileResponse(rec["sanitized_path"], filename=f"{rec['filename']}.sanitized.txt")


@app.delete("/v1/shield/quarantine/{scan_id}")
async def shield_delete(scan_id: str) -> dict[str, Any]:
    try:
        return store.delete_quarantined(scan_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))


@app.post("/v1/shield/allowlist")
async def shield_allowlist(body: AllowlistReq) -> dict[str, Any]:
    return store.add_allowlist(body.sha256, note=body.note)


@app.get("/v1/shield/persistence")
async def shield_persistence() -> dict[str, Any]:
    return {"items": store.list_persistence_items()}


@app.get("/v1/shield/audit/verify")
async def shield_audit_verify() -> dict[str, Any]:
    return store.verify_audit_chain()

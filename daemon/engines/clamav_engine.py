"""Engine 1: ClamAV signature-based antivirus adapter (real clamscan/clamd, zero fabrication)."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any


def get_status() -> dict[str, Any]:
    clamscan = shutil.which("clamscan") or ("/opt/homebrew/bin/clamscan" if Path("/opt/homebrew/bin/clamscan").exists() else None)
    freshclam = shutil.which("freshclam") or ("/opt/homebrew/bin/freshclam" if Path("/opt/homebrew/bin/freshclam").exists() else None)
    db_dir = Path("/opt/homebrew/var/lib/clamav")
    has_db = db_dir.exists() and any(db_dir.glob("*.c*d"))
    version = None
    if clamscan:
        try:
            r = subprocess.run([clamscan, "--version"], capture_output=True, text=True, timeout=5)
            version = (r.stdout or "").strip()
        except Exception:
            pass
    return {
        "installed": bool(clamscan),
        "binary": clamscan,
        "freshclam": freshclam,
        "db_ready": has_db,
        "version": version,
    }


def scan_file(path: Path, timeout_sec: int = 30) -> dict[str, Any]:
    st = get_status()
    if not st["installed"] or not st["db_ready"]:
        return {
            "engine": "clamav",
            "available": False,
            "infected": False,
            "signature": None,
            "note": "ClamAV chưa có CSDL chữ ký (chạy freshclam để cập nhật)." if st["installed"] else "ClamAV chưa được cài.",
        }
    try:
        proc = subprocess.run(
            [st["binary"], "--no-summary", "--infected", str(path)],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        # clamscan exit codes: 0 = clean, 1 = virus found, 2 = error
        if proc.returncode == 1:
            sig = "ClamAV.Malware"
            for line in out.splitlines():
                if "FOUND" in line:
                    sig = line.split(":", 1)[-1].replace("FOUND", "").strip()
                    break
            return {
                "engine": "clamav",
                "available": True,
                "infected": True,
                "signature": sig,
                "raw": out[:400],
            }
        return {
            "engine": "clamav",
            "available": True,
            "infected": False,
            "signature": None,
            "returncode": proc.returncode,
        }
    except subprocess.TimeoutExpired:
        return {"engine": "clamav", "available": True, "infected": False, "signature": None, "error": "timeout"}
    except Exception as exc:  # noqa: BLE001
        return {"engine": "clamav", "available": False, "infected": False, "signature": None, "error": str(exc)}

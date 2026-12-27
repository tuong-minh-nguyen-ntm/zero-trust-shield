"""Windows/Cross-platform standalone entry point for Zero-Trust Shield (.exe via PyInstaller)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import uvicorn

# Ensure daemon modules resolve when frozen by PyInstaller
if getattr(sys, "frozen", False):
    BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    DAEMON_DIR = BASE_DIR / "daemon"
else:
    DAEMON_DIR = Path(__file__).resolve().parent / "daemon"

if str(DAEMON_DIR) not in sys.path:
    sys.path.insert(0, str(DAEMON_DIR))

# Redirect stdout/stderr when built with --noconsole
if sys.stdout is None or sys.stderr is None:
    log_dir = Path.home() / "AppData" / "Local" / "ZeroTrustShield"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = open(log_dir / "shield.log", "a", encoding="utf-8")
    sys.stdout = sys.stdout or log_file
    sys.stderr = sys.stderr or log_file


def main() -> None:
    port = int(os.environ.get("ZTS_PORT", "4175"))
    host = os.environ.get("ZTS_HOST", "127.0.0.1")
    uvicorn.run("server:app", host=host, port=port, log_config=None)


if __name__ == "__main__":
    main()

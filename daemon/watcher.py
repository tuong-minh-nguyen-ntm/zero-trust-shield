"""Real-Time macOS Folder Watcher (Downloads, Desktop, USB Volumes) -> Auto-Quarantine + Native Alert."""
from __future__ import annotations

import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from quarantine import ShieldStore

SKIP_SUFFIXES = {".crdownload", ".download", ".part", ".tmp", ".DS_Store"}


def _notify_macos(title: str, subtitle: str, body: str) -> None:
    try:
        esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        script = f'display notification "{esc(body[:180])}" with title "{esc(title)}" subtitle "{esc(subtitle)}" sound name "Basso"'
        subprocess.run(["osascript", "-e", script], capture_output=True, timeout=3)
    except Exception:
        pass


class RealtimeWatcher:
    def __init__(self, store: ShieldStore, watch_dirs: list[Path] | None = None, poll_interval: float = 2.0):
        self.store = store
        self.watch_dirs = watch_dirs or [
            Path.home() / "Downloads",
            Path.home() / "Desktop",
        ]
        self.poll_interval = max(1.0, poll_interval)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._seen: dict[str, tuple[float, int]] = {}
        self.enabled = False
        self.last_event: dict[str, Any] | None = None

    def _snapshot_initial(self) -> None:
        for d in self.watch_dirs:
            if not d.exists():
                continue
            try:
                for entry in os.scandir(d):
                    if entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        self._seen[entry.path] = (st.st_mtime, st.st_size)
            except OSError:
                continue

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._snapshot_initial()
        self._stop.clear()
        self.enabled = True
        self._thread = threading.Thread(target=self._run, name="zt-shield-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.enabled = False
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            for d in self.watch_dirs:
                if not d.exists():
                    continue
                try:
                    for entry in os.scandir(d):
                        if entry.name.startswith(".") or not entry.is_file(follow_symlinks=False):
                            continue
                        if Path(entry.name).suffix.lower() in SKIP_SUFFIXES:
                            continue
                        st = entry.stat(follow_symlinks=False)
                        sig = (st.st_mtime, st.st_size)
                        if self._seen.get(entry.path) == sig:
                            continue
                        self._seen[entry.path] = sig
                        res = self.store.evaluate_file(
                            entry.path,
                            source=f"realtime:{d.name}",
                            quarantine_move=True,
                        )
                        self.last_event = {
                            "filename": res["filename"],
                            "verdict": res["verdict"],
                            "risk_score": res["risk_score"],
                            "scan_id": res["scan_id"],
                            "ts": time.time(),
                        }
                        if res["locked"]:
                            first = (res["report"].get("findings") or [{}])[0]
                            tech = first.get("technique", "Phát hiện mã độc")
                            _notify_macos(
                                "Zero-Trust Shield đã KHOÁ tệp nguy hiểm",
                                f"{res['filename']} ({res['verdict']} · {res['risk_score']}/100)",
                                tech,
                            )
                except OSError:
                    continue
            self._stop.wait(self.poll_interval)

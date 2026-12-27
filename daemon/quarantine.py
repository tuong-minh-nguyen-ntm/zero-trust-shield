"""Quarantine Vault (0700), SHA-256 cache, Allowlist, macOS Persistence audit, and Hash-Chain Audit Log."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import scanner

DEFAULT_DATA_DIR = Path.home() / "Library" / "Application Support" / "ZeroTrustShield"


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


class ShieldStore:
    def __init__(self, data_dir: Path | None = None):
        self.data_dir = Path(data_dir or DEFAULT_DATA_DIR)
        self.quarantine_dir = self.data_dir / "Quarantine"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.quarantine_dir, 0o700)
        except OSError:
            pass
        self.db_path = self.data_dir / "shield.sqlite3"
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    original_path TEXT,
                    quarantine_path TEXT,
                    sanitized_path TEXT,
                    source TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    warning_md TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    decided_by TEXT,
                    decided_at REAL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_sha ON scans(sha256)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS allowlist (
                    sha256 TEXT PRIMARY KEY,
                    note TEXT,
                    added_by TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    action TEXT NOT NULL,
                    scan_id TEXT,
                    actor TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def append_audit(self, action: str, *, scan_id: str | None = None, actor: str = "shield", detail: dict[str, Any] | None = None) -> dict[str, Any]:
        ts = time.time()
        detail_json = _canonical(detail or {})
        with self._lock, self._connect() as conn:
            last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = last["entry_hash"] if last else "GENESIS"
            material = f"{prev_hash}|{ts:.6f}|{action}|{scan_id or ''}|{actor}|{detail_json}"
            entry_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_log (ts, action, scan_id, actor, detail_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, action, scan_id, actor, detail_json, prev_hash, entry_hash),
            )
            conn.commit()
        return {"ts": ts, "action": action, "scan_id": scan_id, "actor": actor, "entry_hash": entry_hash}

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        prev = "GENESIS"
        for r in rows:
            if r["prev_hash"] != prev:
                return {"valid": False, "checked": r["id"], "error": f"Broken prev_hash at id={r['id']}"}
            material = f"{prev}|{r['ts']:.6f}|{r['action']}|{r['scan_id'] or ''}|{r['actor']}|{r['detail_json']}"
            expected = hashlib.sha256(material.encode("utf-8")).hexdigest()
            if expected != r["entry_hash"]:
                return {"valid": False, "checked": r["id"], "error": f"Tampered entry_hash at id={r['id']}"}
            prev = expected
        return {"valid": True, "entries": len(rows), "head_hash": prev}

    def is_allowlisted(self, sha256_hex: str) -> bool:
        if not sha256_hex:
            return False
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT 1 FROM allowlist WHERE sha256 = ?", (sha256_hex,)).fetchone()
        return row is not None

    def add_allowlist(self, sha256_hex: str, *, note: str = "", actor: str = "owner") -> dict[str, Any]:
        sha = sha256_hex.strip().lower()
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO allowlist (sha256, note, added_by, created_at) VALUES (?, ?, ?, ?)",
                (sha, note[:200], actor, now),
            )
            conn.execute(
                "UPDATE scans SET status = 'clear', decided_by = ?, decided_at = ? WHERE sha256 = ? AND status = 'locked'",
                (actor, now, sha),
            )
            conn.commit()
        self.append_audit("allowlist_add", actor=actor, detail={"sha256": sha, "note": note})
        return {"ok": True, "sha256": sha}

    def evaluate_file(
        self,
        path: str | Path,
        *,
        filename: str | None = None,
        source: str = "manual",
        quarantine_move: bool = False,
        use_isolated_worker: bool = True,
        run_clamav: bool = True,
        run_yara: bool = True,
    ) -> dict[str, Any]:
        p = Path(path)
        display = Path(filename or p.name).name
        report = scanner.scan_file_full(
            p,
            filename=display,
            use_isolated_worker=use_isolated_worker,
            run_clamav=run_clamav,
            run_yara=run_yara,
        )
        sha = report.get("sha256") or ""
        if sha and self.is_allowlisted(sha):
            report["verdict"] = "CLEAN"
            report["risk_score"] = 0
            report["allowlisted"] = True

        verdict = report["verdict"]
        status = "clear" if verdict == "CLEAN" else "locked"
        warning_md = scanner.render_warning_markdown(report) if verdict != "CLEAN" else ""

        q_path: Path | None = None
        san_path: Path | None = None
        if status == "locked" and p.is_file():
            scan_id = report["scan_id"]
            q_path = self.quarantine_dir / f"{scan_id}_{display}.locked"
            san_path = self.quarantine_dir / f"{scan_id}_{display}.sanitized.txt"
            warn_path = self.quarantine_dir / f"{scan_id}_{display}.warning.md"
            try:
                if quarantine_move:
                    shutil.move(str(p), str(q_path))
                else:
                    shutil.copy2(str(p), str(q_path))
                os.chmod(q_path, 0o400)
                san_path.write_text(report.get("sanitized_text") or "[No safe text extracted]", encoding="utf-8")
                warn_path.write_text(warning_md, encoding="utf-8")
            except OSError:
                q_path = None

        now = time.time()
        stored_report = {k: v for k, v in report.items() if k != "sanitized_text"}
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, sha256, filename, original_path, quarantine_path, sanitized_path,
                    source, verdict, risk_score, status, report_json, warning_md, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["scan_id"],
                    sha,
                    display,
                    str(p),
                    str(q_path) if q_path else None,
                    str(san_path) if san_path else None,
                    source,
                    verdict,
                    int(report["risk_score"]),
                    status,
                    json.dumps(stored_report, ensure_ascii=False),
                    warning_md,
                    now,
                ),
            )
            conn.commit()

        self.append_audit(
            "file_scanned",
            scan_id=report["scan_id"],
            detail={"filename": display, "source": source, "verdict": verdict, "score": report["risk_score"], "status": status},
        )
        return {
            "scan_id": report["scan_id"],
            "filename": display,
            "sha256": sha,
            "source": source,
            "verdict": verdict,
            "risk_score": int(report["risk_score"]),
            "status": status,
            "locked": status == "locked",
            "report": stored_report,
            "warning_md": warning_md,
        }

    def list_scans(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit or 100), 500))
        with self._lock, self._connect() as conn:
            if status:
                rows = conn.execute("SELECT * FROM scans WHERE status = ? ORDER BY created_at DESC LIMIT ?", (status, lim)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (lim,)).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def release_scan(self, scan_id: str, *, mode: str = "sanitized", confirm: str = "", actor: str = "owner") -> dict[str, Any]:
        rec = self.get_scan(scan_id)
        if not rec:
            raise FileNotFoundError(f"Scan not found: {scan_id}")
        sha8 = (rec.get("sha256") or "")[:8]
        if mode == "original":
            expected = f"RELEASE {sha8}"
            if confirm.strip() != expected:
                raise PermissionError(f"Để mở bản gốc cần nhập chính xác xác nhận: '{expected}'")
            new_status = "released_original"
            file_to_return = rec.get("quarantine_path") or rec.get("original_path")
        else:
            new_status = "released_sanitized"
            file_to_return = rec.get("sanitized_path")

        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE scans SET status = ?, decided_by = ?, decided_at = ? WHERE scan_id = ?",
                (new_status, actor, now, scan_id),
            )
            conn.commit()
        self.append_audit("quarantine_release", scan_id=scan_id, actor=actor, detail={"mode": mode})
        return {"ok": True, "scan_id": scan_id, "status": new_status, "file_path": file_to_return}

    def delete_quarantined(self, scan_id: str, *, actor: str = "owner") -> dict[str, Any]:
        rec = self.get_scan(scan_id)
        if not rec:
            raise FileNotFoundError(f"Scan not found: {scan_id}")
        for k in ("quarantine_path", "sanitized_path"):
            p = rec.get(k)
            if p and Path(p).exists():
                try:
                    os.chmod(p, 0o600)
                    Path(p).unlink()
                except OSError:
                    pass
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE scans SET status = 'deleted', decided_by = ?, decided_at = ? WHERE scan_id = ?",
                (actor, now, scan_id),
            )
            conn.commit()
        self.append_audit("quarantine_delete", scan_id=scan_id, actor=actor)
        return {"ok": True, "scan_id": scan_id, "status": "deleted"}

    @staticmethod
    def list_persistence_items() -> list[dict[str, Any]]:
        dirs = [
            Path.home() / "Library" / "LaunchAgents",
            Path("/Library/LaunchAgents"),
            Path("/Library/LaunchDaemons"),
        ]
        items: list[dict[str, Any]] = []
        for d in dirs:
            if not d.exists():
                continue
            try:
                for entry in sorted(d.iterdir()):
                    if entry.suffix == ".plist" and entry.is_file():
                        st = entry.stat()
                        items.append(
                            {
                                "name": entry.name,
                                "path": str(entry),
                                "scope": "user" if str(d).startswith(str(Path.home())) else "system",
                                "modified_at": st.st_mtime,
                                "size_bytes": st.st_size,
                            }
                        )
            except PermissionError:
                continue
        return items

    @staticmethod
    def _row_to_dict(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "scan_id": r["scan_id"],
            "sha256": r["sha256"],
            "filename": r["filename"],
            "original_path": r["original_path"],
            "quarantine_path": r["quarantine_path"],
            "sanitized_path": r["sanitized_path"],
            "source": r["source"],
            "verdict": r["verdict"],
            "risk_score": r["risk_score"],
            "status": r["status"],
            "locked": r["status"] == "locked",
            "report": json.loads(r["report_json"] or "{}"),
            "warning_md": r["warning_md"],
            "created_at": r["created_at"],
            "decided_by": r["decided_by"],
            "decided_at": r["decided_at"],
        }

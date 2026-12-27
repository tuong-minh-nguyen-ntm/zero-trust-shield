"""Engine 2: YARA behavioral malware & macOS stealer rule engine."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

DEFAULT_RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


def get_status(rules_dir: Path | None = None) -> dict[str, Any]:
    yara_bin = shutil.which("yara") or ("/opt/homebrew/bin/yara" if Path("/opt/homebrew/bin/yara").exists() else None)
    rdir = rules_dir or DEFAULT_RULES_DIR
    rule_files = sorted(str(p) for p in rdir.glob("*.yar")) if rdir.exists() else []
    version = None
    if yara_bin:
        try:
            r = subprocess.run([yara_bin, "--version"], capture_output=True, text=True, timeout=5)
            version = (r.stdout or "").strip()
        except Exception:
            pass
    return {
        "installed": bool(yara_bin),
        "binary": yara_bin,
        "version": version,
        "rule_files": rule_files,
        "rules_count": len(rule_files),
    }


def scan_file(path: Path, rules_dir: Path | None = None, timeout_sec: int = 15) -> dict[str, Any]:
    st = get_status(rules_dir)
    if not st["installed"] or not st["rule_files"]:
        return {
            "engine": "yara",
            "available": False,
            "matches": [],
            "note": "YARA chưa được cài hoặc chưa có tệp luật .yar.",
        }
    matches: list[dict[str, Any]] = []
    for rf in st["rule_files"]:
        try:
            proc = subprocess.run(
                [st["binary"], "-m", rf, str(path)],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            if proc.returncode == 0 and (proc.stdout or "").strip():
                for line in proc.stdout.strip().splitlines():
                    parts = line.strip().split(" ", 1)
                    rule_name = parts[0]
                    meta = parts[1] if len(parts) > 1 else ""
                    matches.append({"rule": rule_name, "meta": meta[:240], "rule_file": Path(rf).name})
        except Exception:
            continue
    return {
        "engine": "yara",
        "available": True,
        "matches": matches,
    }

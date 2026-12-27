"""Isolated subprocess worker for Document Guard (memory-capped, no network imports)."""
from __future__ import annotations

import json
import resource
import sys
from pathlib import Path

# Add parent directory so `engines.doc_guard` resolves cleanly
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _apply_limits() -> None:
    try:
        # Cap virtual memory / data segment when supported on macOS/Linux
        limit_bytes = 768 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_DATA, (limit_bytes, limit_bytes))
    except Exception:
        pass


def main() -> int:
    _apply_limits()
    if len(sys.argv) < 2:
        print(json.dumps({"error": "missing file path"}))
        return 2
    target = Path(sys.argv[1])
    display = sys.argv[2] if len(sys.argv) >= 3 else target.name
    from engines.doc_guard import inspect_file
    report = inspect_file(target, filename=display)
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

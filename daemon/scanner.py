"""Unified 4-Engine Scanner combining Isolated Document Guard Worker + ClamAV + YARA + Exfil Intent."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from engines import clamav_engine, doc_guard, yara_engine

WORKER_SCRIPT = Path(__file__).resolve().parent / "engines" / "doc_guard_worker.py"


def _run_doc_guard_isolated(path: Path, filename: str, timeout_sec: int = 20) -> dict[str, Any]:
    """Run Document Guard in an isolated subprocess (fail-closed on crash/timeout)."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONIOENCODING": "utf-8"}
    try:
        proc = subprocess.run(
            [sys.executable, str(WORKER_SCRIPT), str(path), filename],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            env=env,
        )
        if proc.returncode == 0 and (proc.stdout or "").strip():
            return json.loads(proc.stdout.strip().splitlines()[-1])
        # Fail-closed on parser error
        return {
            "scan_id": f"zts_err_{int(time.time())}",
            "filename": filename,
            "sha256": doc_guard._sha256_file(path) if path.is_file() else "",
            "size_bytes": path.stat().st_size if path.is_file() else 0,
            "detected_type": "parser_error",
            "declared_ext": Path(filename).suffix.lower(),
            "type_mismatch": False,
            "verdict": "SUSPICIOUS",
            "risk_score": 55,
            "findings": [
                {
                    "severity": "high",
                    "location": {"part": "isolated_worker"},
                    "technique": "Lỗi/crash khi phân tích tài liệu (Fail-Closed)",
                    "malicious_code": (proc.stderr or f"exit={proc.returncode}")[:180],
                    "target_data": ["Nghi vấn tệp dị dạng tấn công trình phân tích"],
                    "exfil_channel": "",
                    "explanation_vi": "Worker cách ly gặp lỗi khi đọc tệp nên hệ thống tự động khoá để đảm bảo an toàn.",
                }
            ],
            "sanitized_text": "",
        }
    except subprocess.TimeoutExpired:
        return {
            "scan_id": f"zts_to_{int(time.time())}",
            "filename": filename,
            "sha256": doc_guard._sha256_file(path) if path.is_file() else "",
            "size_bytes": path.stat().st_size if path.is_file() else 0,
            "detected_type": "timeout",
            "declared_ext": Path(filename).suffix.lower(),
            "type_mismatch": False,
            "verdict": "SUSPICIOUS",
            "risk_score": 60,
            "findings": [
                {
                    "severity": "high",
                    "location": {"part": "isolated_worker"},
                    "technique": "Quá thời gian phân tích (Timeout 20s)",
                    "malicious_code": filename,
                    "target_data": ["Nghi vấn tệp quá phức tạp / DoS"],
                    "exfil_channel": "",
                    "explanation_vi": "Worker phân tích quá 20 giây nên bị ngắt và khoá tệp (fail-closed).",
                }
            ],
            "sanitized_text": "",
        }


def scan_file_full(
    path: str | Path,
    *,
    filename: str | None = None,
    use_isolated_worker: bool = True,
    run_clamav: bool = True,
    run_yara: bool = True,
) -> dict[str, Any]:
    """Run all 4 Zero-Trust Shield engines and merge into a unified report."""
    t0 = time.perf_counter()
    p = Path(path)
    display_name = Path(filename or p.name).name

    # Engine 3 & 4: Document Guard + Exfil Intent Analyzer
    if use_isolated_worker:
        report = _run_doc_guard_isolated(p, display_name)
    else:
        report = doc_guard.inspect_file(p, filename=display_name)

    findings = list(report.get("findings") or [])
    engines_used: dict[str, Any] = {"doc_guard": {"available": True, "isolated": use_isolated_worker}}

    # Engine 1: ClamAV
    if run_clamav and p.is_file():
        c_res = clamav_engine.scan_file(p)
        engines_used["clamav"] = c_res
        if c_res.get("infected"):
            sig = c_res.get("signature") or "ClamAV.Malware"
            findings.insert(
                0,
                {
                    "severity": "critical",
                    "location": {"part": "clamav_signature"},
                    "technique": f"Chữ ký Virus ClamAV: {sig}",
                    "malicious_code": sig,
                    "target_data": ["Mã độc / Virus đã biết (ClamAV DB)"],
                    "exfil_channel": "",
                    "explanation_vi": f"Động cơ diệt virus ClamAV phát hiện chữ ký mã độc '{sig}'.",
                },
            )

    # Engine 2: YARA
    if run_yara and p.is_file():
        y_res = yara_engine.scan_file(p)
        engines_used["yara"] = y_res
        for m in y_res.get("matches") or []:
            rname = m.get("rule", "YARA_Match")
            findings.insert(
                0,
                {
                    "severity": "critical",
                    "location": {"part": f"yara:{m.get('rule_file', 'rules.yar')}"},
                    "technique": f"Luật hành vi YARA: {rname}",
                    "malicious_code": m.get("meta") or rname,
                    "target_data": ["Hành vi đánh cắp dữ liệu / mã độc macOS (YARA)"],
                    "exfil_channel": "",
                    "explanation_vi": f"Bộ luật hành vi YARA '{rname}' phát hiện mẫu mã độc trong tệp.",
                },
            )

    verdict, score = doc_guard.compute_verdict(findings)
    report["findings"] = findings
    report["verdict"] = verdict
    report["risk_score"] = score
    report["engines"] = engines_used
    report["total_scan_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return report


def render_warning_markdown(report: dict[str, Any]) -> str:
    """Render a human-readable Vietnamese warning report answering: which line, what malware, what MacBook data."""
    verdict = report.get("verdict", "UNKNOWN")
    score = report.get("risk_score", 0)
    fname = report.get("filename", "unknown")
    sha = (report.get("sha256") or "")[:16]
    findings = report.get("findings") or []

    lines = [
        f"# ⚠️ BẢN CẢNH BÁO ZERO-TRUST SHIELD — {verdict} ({score}/100)",
        "",
        f"- **Tệp tin**: `{fname}`",
        f"- **SHA-256**: `{sha}...`",
        f"- **Định dạng phát hiện**: `{report.get('detected_type', '?')}` (khai báo: `{report.get('declared_ext', '')}`)",
        f"- **Số phát hiện**: **{len(findings)}**",
        "",
        "| Dòng / Vị trí | Mức độ | Mã độc / Kỹ thuật | Đang cố lấy gì từ MacBook | Kênh gửi đi |",
        "| --- | --- | --- | --- | --- |",
    ]
    for f in findings:
        loc = f.get("location") or {}
        loc_parts = []
        if loc.get("line"):
            loc_parts.append(f"Dòng {loc['line']}")
        if loc.get("page"):
            loc_parts.append(f"Trang {loc['page']}")
        if loc.get("sheet"):
            loc_parts.append(f"Sheet {loc['sheet']}")
        if loc.get("part") and not loc_parts:
            loc_parts.append(str(loc["part"]))
        loc_str = " · ".join(loc_parts) or "-"
        sev = str(f.get("severity", "medium")).upper()
        tech = f"{f.get('technique', '')}: `{str(f.get('malicious_code', ''))[:90]}`".replace("|", "\\|")
        targets = ", ".join(f.get("target_data") or []) or "Chiếm quyền / chưa rõ"
        chan = f.get("exfil_channel") or "-"
        lines.append(f"| {loc_str} | **{sev}** | {tech} | {targets} | {chan} |")

    lines.extend(
        [
            "",
            "## Giải thích chi tiết",
        ]
    )
    for idx, f in enumerate(findings, start=1):
        lines.append(f"{idx}. {f.get('explanation_vi', '')}")

    lines.extend(
        [
            "",
            "> **Lưu ý:** Tệp đã bị **khoá cứng trong Quarantine Vault**. Bạn chỉ nên mở **bản đã làm sạch (`[REDACTED]`)** hoặc xoá vĩnh viễn.",
        ]
    )
    return "\n".join(lines)

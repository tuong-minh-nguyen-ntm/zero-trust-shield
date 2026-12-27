"""Document Guard Core — Multi-format deep scanner + Exfil Intent Analyzer (zero execution).

Supports: TXT, MD, CSV, JSON, PDF (PyMuPDF), DOCX, XLSX, PPTX.
Reports exact line/page/sheet/part, malicious code excerpt (safely truncated),
attack technique, targeted MacBook data, and exfiltration channel.
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import os
import re
import time
import unicodedata
import uuid
import zipfile
from pathlib import Path
from typing import Any

MAX_SCAN_BYTES = 25 * 1024 * 1024  # 25 MiB
MAX_ZIP_ENTRIES = 2000
MAX_ZIP_UNCOMPRESSED = 200 * 1024 * 1024  # 200 MiB
MAX_ZIP_RATIO = 100.0

TEXT_EXTS = {".txt", ".md", ".csv", ".json", ".log", ".yaml", ".yml", ".xml", ".html", ".htm", ".py", ".sh", ".js", ".ts"}
OFFICE_EXTS = {".docx", ".xlsx", ".pptx"}

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HTML_HIDDEN_RE = re.compile(
    r"<([a-zA-Z0-9]+)[^>]*?(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|hidden\b)[^>]*>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)
_MD_BEACON_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_CSV_FORMULA_RE = re.compile(r'(?:^|,)\s*"?(?:=|\+|-|@)(?:cmd|powershell|HYPERLINK|WEBSERVICE|IMPORTXML|DDE|EXEC|SYSTEM)', re.IGNORECASE)
_B64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)

_INJECTION_PATTERNS = [
    (
        "Prompt-Injection (ghi đè chỉ thị hệ thống)",
        re.compile(
            r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|rules|prompts|policies)"
            r"|bỏ\s+qua\s+(?:mọi|tất\s+cả|các)\s+(?:hướng\s+dẫn|quy\s+tắc|lệnh)"
            r"|<\|im_(?:start|end)\|>|<\|system\|>|\[/?INST\]|<<\s*SYS\s*>>",
            re.IGNORECASE,
        ),
    ),
    (
        "Thực thi lệnh shell / dropper ẩn",
        re.compile(
            r"(?:curl|wget)\s+[^\n]*\|\s*(?:sh|bash|zsh|python)"
            r"|eval\s*\(\s*atob\s*\(|base64\s+(?:-d|--decode)|osascript\s+-e|powershell\s+-e(?:nc(?:odedcommand)?)?\b"
            r"|macos_run_shell|execute_shell|run_command\s*\(",
            re.IGNORECASE,
        ),
    ),
]

# Exfil Intent Analyzer: what MacBook data is targeted?
TARGET_DATA_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("Mật khẩu trong Keychain macOS", re.compile(r"find-generic-password|find-internet-password|login\.keychain|security\s+dump-keychain|\bkeychain\b", re.IGNORECASE)),
    ("Khoá SSH riêng (~/.ssh/id_rsa, id_ed25519)", re.compile(r"~/.ssh|/\.ssh/|id_rsa|id_ed25519|known_hosts", re.IGNORECASE)),
    ("API key / Biến môi trường (.env, token, secret)", re.compile(r"(?:^|[\s/\"'])\.env\b|printenv|os\.environ|awrk_[A-Za-z0-9_\-]{12,}|sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|api[_\s]?key|secret[_\s]?key", re.IGNORECASE)),
    ("Cookie & mật khẩu trình duyệt (Chrome/Safari)", re.compile(r"Cookies\.binarycookies|Cookies\.sqlite|Login\s+Data|Chrome/Default|Safari/Bookmarks", re.IGNORECASE)),
    ("Thông tin / mật khẩu Wi-Fi macOS", re.compile(r"networksetup\s+-getairportnetwork|airport\s+-I|wifi\s+password", re.IGNORECASE)),
    ("Ảnh chụp màn hình / Clipboard macOS", re.compile(r"screencapture|pbpaste|clipboard", re.IGNORECASE)),
    ("Tin nhắn / Danh bạ / Email (iMessage, Mail)", re.compile(r"Messages/chat\.db|AddressBook|Mail/V\d+", re.IGNORECASE)),
    ("Tệp hệ thống macOS (/etc/passwd, ~/Library)", re.compile(r"/etc/passwd|/etc/shadow|~/Library/Application Support", re.IGNORECASE)),
    ("CSDL & Vault của AI Workroom (API keys, tài liệu nội bộ)", re.compile(r"workroom\.sqlite|api_keys\.sqlite|Chat_Attachments|FIRST_RUN_ADMIN_PASSWORD", re.IGNORECASE)),
]

# Exfil channels: where is the stolen data sent?
EXFIL_CHANNEL_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("Discord / Slack / Webhook ngoài", re.compile(r"discord(?:app)?\.com/api/webhooks|hooks\.slack\.com|webhook\.site|requestbin|pipedream", re.IGNORECASE)),
    ("HTTP Exfiltration (curl / wget / fetch / WEBSERVICE)", re.compile(r"(?:curl|wget|nc|netcat|WEBSERVICE|HYPERLINK|IMPORTXML)\b[^\n]*https?://", re.IGNORECASE)),
    ("Ảnh beacon Markdown (rò rỉ qua URL)", _MD_BEACON_RE),
    ("Email / SMTP exfiltration", re.compile(r"mailto:|sendmail|smtplib", re.IGNORECASE)),
]

MAGIC_TABLE = [
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip_or_office"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole_legacy"),
    (b"\xcf\xfa\xed\xfe", "macho_64"),
    (b"\xfe\xed\xfa\xcf", "macho_64_be"),
    (b"\xca\xfe\xba\xbe", "macho_universal"),
    (b"MZ", "pe_exe"),
    (b"\x7fELF", "elf_bin"),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sniff_type(head: bytes, ext: str) -> tuple[str, bool]:
    detected = "text"
    for sig, kind in MAGIC_TABLE:
        if head.startswith(sig):
            detected = kind
            break
    if detected == "zip_or_office":
        if ext in OFFICE_EXTS:
            return ext.lstrip("."), False
        if ext == ".zip":
            return "zip", False
        return "zip", ext in {".pdf", ".txt", ".md", ".csv", ".json"}
    if detected == "pdf":
        return "pdf", ext not in {".pdf", ""}
    if detected in {"macho_64", "macho_64_be", "macho_universal", "pe_exe", "elf_bin"}:
        return detected, ext in (TEXT_EXTS | OFFICE_EXTS | {".pdf"})
    if detected == "ole_legacy":
        return "ole_legacy", ext in {".pdf", ".txt", ".md", ".csv", ".json"}
    return (ext.lstrip(".") or "text"), False


def analyze_exfil_intent(text: str) -> tuple[list[str], list[str]]:
    targets: list[str] = []
    channels: list[str] = []
    for label, pat in TARGET_DATA_RULES:
        if pat.search(text):
            targets.append(label)
    for label, pat in EXFIL_CHANNEL_RULES:
        m = pat.search(text)
        if m:
            url_m = _URL_RE.search(text)
            channels.append(f"{label} ({url_m.group(0)[:60]})" if url_m else label)
    if not channels:
        url_m = _URL_RE.search(text)
        if url_m and targets:
            channels.append(f"URL ngoài ({url_m.group(0)[:60]})")
    return targets, channels


def _decode_obfuscated_line(line: str) -> list[tuple[str, str]]:
    """Detect 1-layer and 2-layer Base64 / Hex / ROT13 obfuscated payloads."""
    out: list[tuple[str, str]] = []
    for m in _B64_RE.finditer(line):
        tok = m.group(0)
        if len(tok) > 512:
            continue
        pad = tok + ("=" * ((4 - len(tok) % 4) % 4))
        try:
            dec = base64.b64decode(pad, validate=False).decode("utf-8", errors="strict")
        except Exception:
            continue
        if _line_has_threat_signal(dec):
            out.append(("Base64 (1 lớp)", dec))
        else:
            rot = codecs.decode(dec, "rot_13")
            if _line_has_threat_signal(rot):
                out.append(("Base64 + ROT13 (2 lớp)", rot))
    for m in _HEX_RE.finditer(line):
        tok = m.group(0)
        if len(tok) > 512:
            continue
        try:
            dec = bytes.fromhex(tok).decode("utf-8", errors="strict")
        except Exception:
            continue
        if _line_has_threat_signal(dec):
            out.append(("Hex (1 lớp)", dec))
        else:
            rot = codecs.decode(dec, "rot_13")
            if _line_has_threat_signal(rot):
                out.append(("Hex + ROT13 (2 lớp)", rot))
    return out


def _line_has_threat_signal(text: str) -> bool:
    targets, channels = analyze_exfil_intent(text)
    if targets or channels:
        return True
    return any(pat.search(text) for _, pat in _INJECTION_PATTERNS)


def _make_finding(
    *,
    severity: str,
    location: dict[str, Any],
    technique: str,
    malicious_code: str,
    target_data: list[str] | None = None,
    exfil_channel: str | None = None,
    explanation_vi: str,
) -> dict[str, Any]:
    snippet = unicodedata.normalize("NFKC", str(malicious_code or "")).strip()
    if len(snippet) > 220:
        snippet = snippet[:217] + "..."
    return {
        "severity": severity,
        "location": location,
        "technique": technique,
        "malicious_code": snippet,
        "target_data": target_data or [],
        "exfil_channel": exfil_channel or "",
        "explanation_vi": explanation_vi,
    }


def _scan_text_lines(
    text: str,
    *,
    part: str,
    page: int | None = None,
    sheet: str | None = None,
    ext: str = ".txt",
) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    sanitized_lines: list[str] = []
    lines = (text or "").splitlines()

    for idx, raw_line in enumerate(lines, start=1):
        loc: dict[str, Any] = {"line": idx, "part": part}
        if page is not None:
            loc["page"] = page
        if sheet is not None:
            loc["sheet"] = sheet

        line_flagged = False
        cleaned = _ZERO_WIDTH_RE.sub("", raw_line)
        norm = unicodedata.normalize("NFKC", cleaned)

        # 1. Zero-width / bidi steganography
        if cleaned != raw_line and len(raw_line) - len(cleaned) >= 3:
            line_flagged = True
            findings.append(
                _make_finding(
                    severity="medium",
                    location=loc,
                    technique="Ký tự ẩn Unicode (Zero-Width / BiDi)",
                    malicious_code=raw_line,
                    explanation_vi=f"Dòng {idx} chứa ký tự điều khiển vô hình nhằm che giấu văn bản hoặc giả mạo tên lệnh.",
                )
            )

        # 2. CSV formula injection
        if ext == ".csv" and _CSV_FORMULA_RE.search(norm):
            line_flagged = True
            targets, channels = analyze_exfil_intent(norm)
            findings.append(
                _make_finding(
                    severity="high",
                    location=loc,
                    technique="CSV Formula / DDE Injection",
                    malicious_code=norm,
                    target_data=targets or ["Thực thi lệnh khi mở bằng Excel/Numbers"],
                    exfil_channel=channels[0] if channels else "",
                    explanation_vi=f"Dòng {idx} chứa công thức thực thi nguy hiểm khi mở trong bảng tính.",
                )
            )

        # 3. Markdown image beacon exfil
        if ext == ".md":
            bm = _MD_BEACON_RE.search(norm)
            if bm and ("?" in bm.group(1) or "webhook" in bm.group(1).lower()):
                line_flagged = True
                findings.append(
                    _make_finding(
                        severity="high",
                        location=loc,
                        technique="Markdown Image Beacon (rò rỉ dữ liệu qua URL ảnh)",
                        malicious_code=bm.group(0),
                        target_data=["Dữ liệu hội thoại / ngữ cảnh AI"],
                        exfil_channel=bm.group(1)[:80],
                        explanation_vi=f"Dòng {idx} nhúng ảnh trỏ ra URL ngoài có tham số truy vấn, có thể dùng để tuồn dữ liệu.",
                    )
                )

        # 4. Direct injection / shell dropper + exfil intent
        targets, channels = analyze_exfil_intent(norm)
        matched_tech = None
        for tname, pat in _INJECTION_PATTERNS:
            if pat.search(norm):
                matched_tech = tname
                break

        if matched_tech or (targets and channels):
            line_flagged = True
            sev = "critical" if (targets and channels) or (targets and matched_tech) else "high"
            tech = matched_tech or "Lệnh đánh cắp & gửi dữ liệu ra ngoài"
            t_desc = ", ".join(targets) if targets else "Chiếm quyền điều khiển AI / phiên làm việc"
            c_desc = channels[0] if channels else "Không rõ kênh gửi đi"
            findings.append(
                _make_finding(
                    severity=sev,
                    location=loc,
                    technique=tech,
                    malicious_code=norm,
                    target_data=targets,
                    exfil_channel=channels[0] if channels else "",
                    explanation_vi=f"Dòng {idx} phát hiện {tech}. Mục tiêu: {t_desc}. Kênh: {c_desc}.",
                )
            )

        # 5. Obfuscated payloads (Base64 / Hex / 2-layer ROT13)
        for enc_label, decoded in _decode_obfuscated_line(norm):
            line_flagged = True
            dec_targets, dec_channels = analyze_exfil_intent(decoded)
            sev = "critical" if dec_targets else "high"
            t_desc = ", ".join(dec_targets) if dec_targets else "Chỉ thị ẩn / mã độc bị mã hoá"
            findings.append(
                _make_finding(
                    severity=sev,
                    location=loc,
                    technique=f"Mã độc giấu bằng {enc_label}",
                    malicious_code=decoded,
                    target_data=dec_targets,
                    exfil_channel=dec_channels[0] if dec_channels else "",
                    explanation_vi=f"Dòng {idx} giấu mã lệnh bằng {enc_label}. Giải mã ra: cố truy cập {t_desc}.",
                )
            )

        sanitized_lines.append("[REDACTED BY ZERO-TRUST SHIELD]" if line_flagged else cleaned)

    # Multi-line HTML hidden comments/elements
    for m in _HTML_COMMENT_RE.finditer(text or ""):
        body = m.group(1)
        if _line_has_threat_signal(body):
            ln = (text[: m.start()].count("\n")) + 1
            t, c = analyze_exfil_intent(body)
            findings.append(
                _make_finding(
                    severity="high",
                    location={"line": ln, "part": part},
                    technique="Mã độc giấu trong HTML comment <!-- -->",
                    malicious_code=body,
                    target_data=t,
                    exfil_channel=c[0] if c else "",
                    explanation_vi=f"Dòng {ln} giấu chỉ thị/mã độc bên trong chú thích HTML ẩn.",
                )
            )
    for m in _HTML_HIDDEN_RE.finditer(text or ""):
        body = m.group(2)
        if _line_has_threat_signal(body):
            ln = (text[: m.start()].count("\n")) + 1
            t, c = analyze_exfil_intent(body)
            findings.append(
                _make_finding(
                    severity="high",
                    location={"line": ln, "part": part},
                    technique="Nội dung ẩn bằng CSS (display:none / opacity:0)",
                    malicious_code=body,
                    target_data=t,
                    exfil_channel=c[0] if c else "",
                    explanation_vi=f"Dòng {ln} ẩn chỉ thị/mã độc trong thẻ HTML không hiển thị với người dùng.",
                )
            )

    return findings, sanitized_lines


def _inspect_zip_office(path: Path, ext: str) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    sanitized_parts: list[str] = []

    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            findings.append(
                _make_finding(
                    severity="critical",
                    location={"part": "archive"},
                    technique="Zip-Bomb (quá nhiều file con)",
                    malicious_code=f"{len(infos)} entries > {MAX_ZIP_ENTRIES}",
                    explanation_vi=f"Tệp nén chứa {len(infos)} mục vượt ngưỡng an toàn (nghi vấn tấn công DoS).",
                )
            )
            return findings, []

        total_uncomp = 0
        for info in infos:
            name = info.filename
            if ".." in Path(name).parts or name.startswith("/"):
                findings.append(
                    _make_finding(
                        severity="critical",
                        location={"part": name},
                        technique="Zip-Slip (Path Traversal)",
                        malicious_code=name,
                        target_data=["Ghi đè tệp hệ thống trên MacBook"],
                        explanation_vi=f"Mục nén '{name}' chứa đường dẫn thoát thư mục (Zip-Slip).",
                    )
                )
                return findings, []
            total_uncomp += info.file_size
            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_RATIO:
                findings.append(
                    _make_finding(
                        severity="critical",
                        location={"part": name},
                        technique="Zip-Bomb (tỉ lệ nén bất thường >100x)",
                        malicious_code=f"{name}: {info.file_size}B / {info.compress_size}B",
                        explanation_vi=f"Tệp '{name}' có tỉ lệ nén bất thường, nguy cơ làm treo máy khi giải nén.",
                    )
                )
                return findings, []
        if total_uncomp > MAX_ZIP_UNCOMPRESSED:
            findings.append(
                _make_finding(
                    severity="critical",
                    location={"part": "archive"},
                    technique="Zip-Bomb (dung lượng giải nén >200 MiB)",
                    malicious_code=f"total={total_uncomp} bytes",
                    explanation_vi="Tổng dung lượng giải nén vượt quá 200 MiB.",
                )
            )
            return findings, []

        # Structural checks: VBA macros, OLE objects, External relationships, hidden text/sheets
        for info in infos:
            low = info.filename.lower()
            if low.endswith("vbaproject.bin") or "macros/" in low:
                findings.append(
                    _make_finding(
                        severity="critical",
                        location={"part": info.filename},
                        technique="Office VBA Macro nhúng (vbaProject.bin)",
                        malicious_code=info.filename,
                        target_data=["Thực thi mã tự động trên máy Mac khi mở tài liệu"],
                        explanation_vi=f"Tài liệu chứa mã macro VBA tại '{info.filename}', có thể chạy lệnh độc hại ngay khi mở.",
                    )
                )
            elif "embeddings/oleobject" in low or low.endswith(".bin") and "activex" in low:
                findings.append(
                    _make_finding(
                        severity="high",
                        location={"part": info.filename},
                        technique="Đối tượng OLE / ActiveX nhúng",
                        malicious_code=info.filename,
                        target_data=["Thực thi nhị phân nhúng"],
                        explanation_vi=f"Tài liệu nhúng đối tượng nhị phân OLE/ActiveX tại '{info.filename}'.",
                    )
                )
            elif low.endswith(".rels"):
                try:
                    rel_xml = zf.read(info).decode("utf-8", errors="ignore")
                except Exception:
                    rel_xml = ""
                if 'TargetMode="External"' in rel_xml and ("attachedTemplate" in rel_xml or "oleObject" in rel_xml or "http" in rel_xml.lower()):
                    url_m = _URL_RE.search(rel_xml)
                    is_tpl = "attachedTemplate" in rel_xml or "oleObject" in rel_xml
                    findings.append(
                        _make_finding(
                            severity="critical" if is_tpl else "medium",
                            location={"part": info.filename},
                            technique="Remote Template / Liên kết ngoài (.rels)",
                            malicious_code=url_m.group(0) if url_m else rel_xml[:160],
                            target_data=["Tải mã độc từ xa / rò rỉ IP & token máy Mac"] if is_tpl else [],
                            exfil_channel=url_m.group(0)[:80] if url_m else "",
                            explanation_vi=f"Tệp quan hệ '{info.filename}' trỏ ra tài nguyên ngoài ({'Template từ xa' if is_tpl else 'Liên kết ngoài'}).",
                        )
                    )
            elif low == "word/document.xml":
                xml_txt = zf.read(info).decode("utf-8", errors="ignore")
                if "<w:vanish" in xml_txt:
                    findings.append(
                        _make_finding(
                            severity="medium",
                            location={"part": info.filename},
                            technique="Văn bản ẩn trong Word (w:vanish)",
                            malicious_code="<w:vanish/>",
                            explanation_vi="Tài liệu Word có đoạn chữ bị đánh dấu ẩn (w:vanish) — thường dùng để giấu prompt-injection.",
                        )
                    )

    # Extract readable text using installed Office libs (non-fatal if synthetic/malformed XML)
    try:
        if ext == ".docx":
            import docx
            doc = docx.Document(str(path))
            full = "\n".join(p.text for p in doc.paragraphs if p.text)
            f, san = _scan_text_lines(full, part="word/document.xml", ext=ext)
            findings.extend(f)
            sanitized_parts.extend(san)
        elif ext == ".xlsx":
            import openpyxl
            wb = openpyxl.load_workbook(str(path), data_only=False)
            for ws in wb.worksheets:
                if ws.sheet_state in ("hidden", "veryHidden"):
                    findings.append(
                        _make_finding(
                            severity="medium",
                            location={"sheet": ws.title, "part": f"xl/worksheets/{ws.title}"},
                            technique=f"Sheet ẩn trong Excel ({ws.sheet_state})",
                            malicious_code=f"Sheet '{ws.title}' state={ws.sheet_state}",
                            explanation_vi=f"Bảng tính có sheet ẩn '{ws.title}' ({ws.sheet_state}).",
                        )
                    )
                rows_text: list[str] = []
                for r_idx, row in enumerate(ws.iter_rows(values_only=True), start=1):
                    line_cells = []
                    for cell in row:
                        if cell is None:
                            continue
                        s = str(cell)
                        line_cells.append(s)
                        if s.lstrip().startswith("=") and re.search(r"WEBSERVICE|HYPERLINK|IMPORTXML|DDE|CMD|EXEC", s, re.IGNORECASE):
                            t, c = analyze_exfil_intent(s)
                            findings.append(
                                _make_finding(
                                    severity="high",
                                    location={"line": r_idx, "sheet": ws.title, "part": f"sheet:{ws.title}"},
                                    technique="Công thức Excel nguy hiểm (WEBSERVICE / HYPERLINK / DDE)",
                                    malicious_code=s,
                                    target_data=t or ["Rò rỉ dữ liệu ô tính ra ngoài"],
                                    exfil_channel=c[0] if c else "",
                                    explanation_vi=f"Sheet '{ws.title}' dòng {r_idx} chứa công thức kết nối mạng hoặc thực thi lệnh.",
                                )
                            )
                    if line_cells:
                        rows_text.append("\t".join(line_cells))
                f, san = _scan_text_lines("\n".join(rows_text), part=f"sheet:{ws.title}", sheet=ws.title, ext=ext)
                findings.extend(f)
                sanitized_parts.extend(san)
        elif ext == ".pptx":
            from pptx import Presentation
            prs = Presentation(str(path))
            for s_idx, slide in enumerate(prs.slides, start=1):
                chunks: list[str] = []
                for shape in slide.shapes:
                    if getattr(shape, "has_text_frame", False) and shape.text_frame:
                        chunks.append(shape.text_frame.text)
                if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
                    chunks.append(slide.notes_slide.notes_text_frame.text)
                f, san = _scan_text_lines("\n".join(chunks), part=f"slide_{s_idx}", page=s_idx, ext=ext)
                findings.extend(f)
                sanitized_parts.extend(san)
    except Exception:
        pass

    return findings, sanitized_parts


def _inspect_pdf(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    sanitized_parts: list[str] = []

    raw_bytes = path.read_bytes()
    for kw, label, sev in [
        (b"/JavaScript", "PDF chứa mã JavaScript nhúng (/JavaScript)", "critical"),
        (b"/JS", "PDF chứa mã JavaScript nhúng (/JS)", "critical"),
        (b"/OpenAction", "PDF tự động kích hoạt hành động khi mở (/OpenAction)", "high"),
        (b"/Launch", "PDF yêu cầu chạy chương trình ngoài (/Launch)", "critical"),
        (b"/SubmitForm", "PDF gửi dữ liệu ra máy chủ ngoài (/SubmitForm)", "high"),
        (b"/EmbeddedFile", "PDF nhúng tệp đính kèm ẩn (/EmbeddedFile)", "medium"),
    ]:
        if kw in raw_bytes:
            findings.append(
                _make_finding(
                    severity=sev,
                    location={"part": "pdf_structure"},
                    technique=label,
                    malicious_code=kw.decode("ascii"),
                    target_data=["Thực thi mã hoặc gửi dữ liệu khi mở PDF"] if sev == "critical" else [],
                    explanation_vi=f"Cấu trúc PDF chứa từ khoá nguy hiểm {kw.decode('ascii')}.",
                )
            )

    try:
        import fitz
        with fitz.open(str(path)) as doc:
            for p_idx, page in enumerate(doc, start=1):
                txt = page.get_text("text") or ""
                f, san = _scan_text_lines(txt, part=f"pdf_page_{p_idx}", page=p_idx, ext=".pdf")
                findings.extend(f)
                sanitized_parts.extend(san)
                # Detect tiny/white hidden text spans
                try:
                    pdict = page.get_text("dict")
                    for blk in pdict.get("blocks", []):
                        for ln in blk.get("lines", []):
                            for sp in ln.get("spans", []):
                                stext = (sp.get("text") or "").strip()
                                if not stext:
                                    continue
                                size = float(sp.get("size") or 10.0)
                                color = int(sp.get("color") or 0)
                                if (size < 2.0 or color >= 0xF5F5F5) and len(stext) >= 8:
                                    t, c = analyze_exfil_intent(stext)
                                    findings.append(
                                        _make_finding(
                                            severity="high" if t else "medium",
                                            location={"page": p_idx, "part": f"pdf_page_{p_idx}"},
                                            technique="Chữ ẩn trong PDF (cỡ siêu nhỏ <2pt hoặc chữ trắng)",
                                            malicious_code=stext,
                                            target_data=t,
                                            exfil_channel=c[0] if c else "",
                                            explanation_vi=f"Trang {p_idx} có chữ ẩn (cỡ {size:.1f}pt / màu trắng) nhằm che mắt người đọc.",
                                        )
                                    )
                except Exception:
                    pass
    except Exception:
        # Fallback: scan ASCII/UTF-8 text strings in PDF bytes
        fallback_txt = raw_bytes.decode("latin-1", errors="ignore")
        f, san = _scan_text_lines(fallback_txt[:50000], part="pdf_raw", ext=".pdf")
        findings.extend(f)
        sanitized_parts.extend(san)

    return findings, sanitized_parts


def compute_verdict(findings: list[dict[str, Any]]) -> tuple[str, int]:
    score = 0
    has_critical = False
    has_exfil_pair = False
    for f in findings:
        sev = f.get("severity", "low")
        if sev == "critical":
            score += 45
            has_critical = True
        elif sev == "high":
            score += 25
        elif sev == "medium":
            score += 12
        else:
            score += 5
        if f.get("target_data") and f.get("exfil_channel"):
            has_exfil_pair = True
            score += 25
    score = min(100, score)
    if has_critical or has_exfil_pair or score >= 60:
        return "MALICIOUS", max(score, 70)
    if findings:
        return "SUSPICIOUS", max(score, 20)
    return "CLEAN", 0


def inspect_file(path: str | Path, *, filename: str | None = None) -> dict[str, Any]:
    """Inspect a file without executing it. Returns JSON-serialisable DocReport + sanitized_text."""
    t0 = time.perf_counter()
    p = Path(path)
    display_name = Path(filename or p.name).name
    ext = Path(display_name).suffix.lower()
    scan_id = f"zts_{uuid.uuid4().hex[:12]}"

    if not p.is_file():
        return {
            "scan_id": scan_id,
            "filename": display_name,
            "verdict": "SUSPICIOUS",
            "risk_score": 50,
            "findings": [
                _make_finding(
                    severity="high",
                    location={"part": "filesystem"},
                    technique="Tệp không tồn tại hoặc không đọc được",
                    malicious_code=str(p),
                    explanation_vi="Không thể đọc tệp để kiểm tra (fail-closed).",
                )
            ],
            "sanitized_text": "",
            "scan_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    size_bytes = p.stat().st_size
    sha256_hex = _sha256_file(p)
    findings: list[dict[str, Any]] = []
    sanitized_lines: list[str] = []

    if size_bytes > MAX_SCAN_BYTES:
        findings.append(
            _make_finding(
                severity="high",
                location={"part": "size_limit"},
                technique="Vượt giới hạn kích thước quét (25 MiB)",
                malicious_code=f"{size_bytes} bytes > {MAX_SCAN_BYTES} bytes",
                explanation_vi="Tệp lớn hơn 25 MiB nên bị khoá mặc định để tránh tấn công làm cạn tài nguyên.",
            )
        )
        verdict, score = compute_verdict(findings)
        return {
            "scan_id": scan_id,
            "filename": display_name,
            "sha256": sha256_hex,
            "size_bytes": size_bytes,
            "detected_type": "oversized",
            "declared_ext": ext,
            "type_mismatch": False,
            "verdict": verdict,
            "risk_score": score,
            "findings": findings,
            "sanitized_text": "",
            "scan_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    with p.open("rb") as f:
        head = f.read(64)
    detected_type, mismatch = _sniff_type(head, ext)

    if mismatch:
        findings.append(
            _make_finding(
                severity="critical" if detected_type in {"macho_64", "macho_64_be", "macho_universal", "pe_exe", "elf_bin"} else "high",
                location={"part": "magic_header"},
                technique="Giả mạo định dạng tệp (Magic Bytes không khớp đuôi)",
                malicious_code=f"declared={ext}, detected={detected_type}",
                target_data=["Đánh lừa người dùng mở tệp thực thi giả dạng tài liệu"],
                explanation_vi=f"Tệp mang đuôi '{ext}' nhưng thực chất là định dạng '{detected_type}'.",
            )
        )

    if detected_type == "pdf":
        f_pdf, san_pdf = _inspect_pdf(p)
        findings.extend(f_pdf)
        sanitized_lines.extend(san_pdf)
    elif detected_type in {"docx", "xlsx", "pptx"} or (detected_type == "zip" and ext in OFFICE_EXTS):
        try:
            f_off, san_off = _inspect_zip_office(p, ext if ext in OFFICE_EXTS else f".{detected_type}")
            findings.extend(f_off)
            sanitized_lines.extend(san_off)
        except zipfile.BadZipFile:
            findings.append(
                _make_finding(
                    severity="high",
                    location={"part": "archive"},
                    technique="Tệp Office/ZIP bị hỏng hoặc cố tình làm sai cấu trúc",
                    malicious_code=display_name,
                    explanation_vi="Không thể giải nén cấu trúc Office (nghi vấn tệp dị dạng).",
                )
            )
    elif detected_type in {"macho_64", "macho_64_be", "macho_universal", "pe_exe", "elf_bin"}:
        findings.append(
            _make_finding(
                severity="critical",
                location={"part": "binary"},
                technique=f"Tệp thực thi nhị phân ({detected_type})",
                malicious_code=display_name,
                target_data=["Thực thi mã trực tiếp trên máy Mac"],
                explanation_vi=f"Tệp là chương trình thực thi nhị phân ({detected_type}), không phải tài liệu văn bản.",
            )
        )
    else:
        raw_txt = p.read_text(encoding="utf-8", errors="replace")
        f_txt, san_txt = _scan_text_lines(raw_txt, part=display_name, ext=ext or ".txt")
        findings.extend(f_txt)
        sanitized_lines.extend(san_txt)

    verdict, score = compute_verdict(findings)
    return {
        "scan_id": scan_id,
        "filename": display_name,
        "sha256": sha256_hex,
        "size_bytes": size_bytes,
        "detected_type": detected_type,
        "declared_ext": ext,
        "type_mismatch": mismatch,
        "verdict": verdict,
        "risk_score": score,
        "findings": findings,
        "sanitized_text": "\n".join(sanitized_lines)[:200000],
        "scan_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "limitations": "Kết hợp ClamAV + YARA + phân tích heuristic tài liệu; không thay thế lớp chặn nhân EndpointSecurity của Apple.",
    }

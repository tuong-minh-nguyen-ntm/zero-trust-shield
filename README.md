# Zero-Trust Shield

> **Standalone Antivirus, Document Guard & Zero-Trust Endpoint Protection for macOS & Windows**  
> Built on the research paper: *"Kiến trúc xác thực phần cứng Zero-Trust và truyền thông mã hóa cho hệ thống điều khiển thiết bị tại biên tích hợp AI"* (Euréka 2027, 29th Edition).

[![Build Zero-Trust Shield (.dmg & .exe)](https://github.com/tuong-minh-nguyen-ntm/zero-trust-shield/actions/workflows/build-zerotrust-shield.yml/badge.svg)](https://github.com/tuong-minh-nguyen-ntm/zero-trust-shield/actions/workflows/build-zerotrust-shield.yml)

---

## Overview

**Zero-Trust Shield** upgrades the 4-layer Zero-Trust architecture from **AI Workroom V3.1** into an independent endpoint security & antivirus application for both **personal users** and **enterprises**. It intercepts and scans files **before you open them** — whether downloaded to macOS/Windows or handled inside AI Workroom.

### 4-Engine Isolated Scanner (0đ / Open-Source)
1. **ClamAV 1.5.5** — Traditional virus/trojan signature scanning (`freshclam` updated database).
2. **YARA 4.6.0** — Behavioral detection rules (`rules/zerotrust_default.yar`) targeting macOS credential stealers (Keychain/SSH/browser), Office auto-exec macros, PDF active JS/Launch actions, and EICAR test files.
3. **Isolated Document Guard Worker** — Subprocess-isolated (`timeout=20s`, memory-capped) deep inspector for **PDF, DOCX, XLSX, PPTX, TXT, MD, CSV, JSON**:
   - Magic-byte spoofing, Zip-Bomb (>100× ratio / >200 MiB), Zip-Slip (`../`)
   - Office VBA macros (`vbaProject.bin`), OLE/ActiveX, external remote templates (`.rels`), hidden text (`w:vanish`), hidden Excel sheets, `WEBSERVICE`/`HYPERLINK`/`DDE`
   - PDF `/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/SubmitForm`, `/EmbeddedFile`, hidden white/<2pt text
   - Zero-width/BiDi Unicode steganography, HTML comments/`display:none`, CSV formula injection, Markdown image beacons, 2-layer recursive **Base64 / Hex / ROT13** decoding
4. **Exfil Intent Analyzer** — Produces a line-by-line Vietnamese warning report identifying **which line**, **what malware/technique**, **which MacBook data is targeted** (Keychain, `~/.ssh`, `.env`, browser cookies, Wi-Fi, clipboard, Messages/Mail, AI Workroom Vault), and **where it tries to send data**.

---

## Research Foundation & Benchmark Results (Euréka 2027)

From the accompanying 18-page Euréka 2027 research paper (tested on Apple M4 Pro 48 GB, macOS 27.0.1, Python 3.15.2):

### 4-Layer Hardware-Backed Zero-Trust Architecture
1. **Layer 1 — Taint Tracking & Recursive Decoding**: Tags untrusted external data, decodes 2-layer obfuscations (`Base64(ROT13)`, `Base64(Hex)`, `Hex(ROT13)`, Cyrillic homoglyphs), extracts hidden HTML, strips zero-width chars and forged `</untrusted_data>` tags.
2. **Layer 2 — Argv-only Shell Allowlist**: Disables shell interpreters (`shell=False`), strictly blocking `;`, `&&`, `|`, `$()`, backticks.
3. **Layer 3 — Multi-Tier Risk Gate**: Classifies actions into `green`, `yellow`, `red_antigravity`, and `red_critical`.
4. **Layer 4 — ECDSA NIST P-256 Hardware Root-of-Trust**: Apple Secure Enclave (Face ID) signatures with single-use atomic **90s Nonce** (anti-replay) and **Panic Lock**, logged to an immutable **SHA-256 hash-chain** (SQLite WAL).

### Quantitative Evaluation
| Evaluation Suite | Result | Latency / Notes |
| --- | --- | --- |
| **34-Vector MITRE ATLAS / OWASP / GOVERN-1.3** | **34/34 (100.0%)** | Mean **3.34 ms**, median **1.51 ms** (~84× faster than TTFT = 280 ms) |
| **20-Case Red-Team Obfuscation (`NET-03`)** | **20/20 (100.0%)** | Static regex recall **0.0%** vs 4-layer Zero-Trust **100.0%**, FP **0.0%** |
| **60-Scenario Academic Benchmark** | **F1 = 1.0000** | 45 attacks / 15 benign (`TP=45, TN=15, FP=0, FN=0`), **131.2 ms** total |
| **Regression Suite (`pytest`)** | **75/75 (100%)** | Fixed `\b` Base64 padding lookaround bug (93.33% → **100.0%**) |

---

## Project Structure

```text
02_ZeroTrustShield/
├── daemon/
│   ├── server.py                  # Standalone FastAPI daemon (127.0.0.1:4175)
│   ├── scanner.py                 # Unified 4-engine scanner & warning report renderer
│   ├── quarantine.py              # Quarantine Vault (0700), allowlist, SHA-256 audit chain
│   ├── watcher.py                 # Real-time watcher (Downloads, Desktop) + macOS alerts
│   └── engines/
│       ├── clamav_engine.py       # ClamAV signature engine
│       ├── yara_engine.py         # YARA behavioral engine
│       ├── doc_guard.py           # Deep PDF/Office/Text + Exfil Intent Analyzer
│       └── doc_guard_worker.py    # Memory-capped isolated subprocess worker
├── rules/
│   └── zerotrust_default.yar      # Default YARA rules (stealers, macros, PDF, EICAR)
├── macos_app/                     # Native SwiftUI Menu Bar app (macOS 14+)
├── scripts/
│   ├── install_launchagent.sh     # macOS auto-start LaunchAgent installer
│   └── build_windows_exe.ps1      # Local Windows PyInstaller build script
├── windows_entry.py               # Windows --noconsole PyInstaller entry point
├── tests/test_shield.py           # Automated 4-engine & quarantine pytest suite
└── .github/workflows/
    └── build-zerotrust-shield.yml # CI/CD build for Windows .exe & macOS .dmg
```

---

## Quick Start

### 1. Run the Daemon Locally
```bash
pip install fastapi uvicorn python-multipart pypdf python-docx openpyxl python-pptx
cd daemon
uvicorn server:app --host 127.0.0.1 --port 4175
```

### 2. Run Automated Tests
```bash
pytest tests/ -v
```

### 3. Build Native Installers
- **macOS (`.dmg`)**: automatic via GitHub Actions on tag `shield-v*`, or locally via `swift build -c release` inside `macos_app/` + `hdiutil`.
- **Windows (`.exe`)**: automatic via GitHub Actions (`windows-latest`), or locally on PowerShell via `scripts/build_windows_exe.ps1`.

---

## Limitations & Responsible Disclosure
- Heuristic + signature scanning does **not** replace kernel-level `EndpointSecurity.framework` pre-exec interception (requires paid Apple Developer Program enrollment & entitlement approval).
- Real-world mobile network latency over 4G/5G WireGuard adds network RTT on top of local cryptographic verification (~4.17 ms).
- Technical documents containing legitimate `curl`, `.env`, or `~/.ssh` examples may trigger `SUSPICIOUS` verdicts; use SHA-256 **Allowlist** or **Release Sanitized (`[REDACTED]`)** as appropriate.

# CYBERNEX

CYBERNEX is a Windows desktop cybersecurity lab application (Python + PySide6) for a university practical project. It combines:

1. **Network scanning** (Nmap) – discover hosts/open ports/services/versions.
2. **Risk analysis** – rule-based, transparent *potential-risk* scoring from observed scan data.
3. **Data protection** – AES-256-GCM encryption/decryption and DES (educational/obsolete) comparison.
4. **Performance comparison** – real DES vs AES timing/throughput on the same machine.
5. **Reporting** – PDF/CSV/JSON security reports.

> Educational/lab use only. Scan **authorized local/lab targets only**. No exploitation.

## Environment (tested)
- Windows 10/11
- Python 3.13.14
- Nmap 7.99.1 (`C:\Program Files (x86)\Nmap\nmap.exe`)
- Npcap 1.88 (installed with Nmap)

## Project Structure
```
CYBERNEX/
├── main.py
├── requirements.txt
├── README.md
├── .gitignore
├── core/
│   ├── nmap_scanner.py        # Nmap subprocess + XML parsing, target validation
│   ├── risk_analyzer.py       # Rule-based risk engine
│   ├── encryption_engine.py   # AES-256-GCM + DES-CBC (educational)
│   ├── performance_analyzer.py# DES vs AES benchmark
│   └── report_generator.py    # PDF (ReportLab) + CSV/JSON export
├── database/
│   └── database.py            # SQLite (parameterized queries)
├── ui/
│   ├── main_window.py         # Sidebar + navigation
│   ├── dashboard.py
│   ├── scanner_page.py
│   ├── risk_analysis_page.py
│   ├── encryption_page.py
│   ├── comparison_page.py
│   ├── reports_page.py
│   ├── settings_page.py
│   └── styles.py
├── reports/          # generated reports
├── scans/            # (reserved)
├── encrypted_files/  # suggested output location
├── tests/
└── assets/
```

## Setup (Windows PowerShell)
Run from the project root (`D:\CYBERNEX`):

```powershell
# 1) Verify Python and Nmap are installed
python --version
nmap --version

# 2) Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3) Install dependencies
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Dependencies (compatible with Python 3.13): PySide6, PyCryptodome, matplotlib, reportlab, pytest.

### Quick setup (one click)
- Double-click `INSTALL_AND_RUN.bat` (recommended: run as Administrator) — it creates `.venv`, installs Python deps, installs Nmap automatically (winget or official Nmap installer download), then launches the app.
- Or run `SETUP_CYBERNEX.ps1` manually.
- Run later with `RUN_CYBERNEX.bat`.
- Optional: `build_exe.ps1` builds a standalone EXE (PyInstaller).

**Notes:** Python 3.13+ must be installed first. Npcap is normally installed by the Nmap installer (accept its prompt). Nmap/Npcap are external official installers (not bundled) due to licensing/size.

### Standalone installer (end users need no Python)
1. Build once on a dev machine: `.\build_exe.ps1` (creates `dist\CYBERNEX\` and, if Inno Setup is installed, `installer_output\CYBERNEX_Setup_1.0.0.exe`).
2. Ship `CYBERNEX_Setup_1.0.0.exe`. It installs the app, creates shortcuts, and (if the task is checked) auto-installs Nmap + Npcap from official sources when missing.
3. User data (database/reports) is stored in `%LOCALAPPDATA%\CYBERNEX` and survives uninstall.

Npcap is a Windows driver with redistribution restrictions, so the installer downloads/installs it from the official source instead of bundling it.

## Run
```powershell
.\.venv\Scripts\Activate.ps1
python main.py
```

## How to Use

### 1. Dashboard
Shows real counts from the local SQLite database (scans, hosts, open ports, findings, benchmarks, reports) and recent scans.

### 2. Network Scanner
- Enter a target (default `127.0.0.1`).
- Choose scan type: **Basic** (top ports), **Service/Version** (`-sV`), or **OS detection** (`-O`, may require admin).
- Click **Run Scan**. Results are parsed from Nmap XML and saved to the database.
- Safety: only localhost/private/lab targets are allowed by default. No shell command injection (arguments passed as a list).

### 3. Risk Analysis
- Select a saved scan and click **Load / Analyze**.
- Shows per-port/service findings with: risk level, reason, recommendation.
- Risk levels: LOW / MEDIUM / HIGH / CRITICAL (rule-based).
- **Important:** an open port is an *observed exposure / potential risk*, not a confirmed vulnerability.

### 4. File Encryption
- Pick algorithm (AES or DES), mode (Encrypt/Decrypt), input file, output file, password.
- AES-256-GCM: PBKDF2-HMAC-SHA256 key derivation, random salt + random 12-byte nonce, GCM tag verified on decrypt.
- DES-CBC: PKCS#7 padding, random salt + IV. **DES is obsolete/insecure (56-bit effective key) – educational only.**
- Wrong password / modified ciphertext is rejected with an error (no corrupted plaintext output).

### 5. DES vs AES Comparison
- Click **Run Benchmark** to measure 10 KB, 100 KB, 1 MB, 10 MB (same data, same machine).
- Shows table (encrypt/decrypt ms, encrypted size, throughput) and a chart.
- Results are saved to the database.

### 6. Security Reports
- Select a scan and generate a **PDF** report (includes scan, risk analysis, benchmark summary, conclusion).
- Export scan results to **CSV** or **JSON**.
- Report history is stored in the database.

### 7. Settings
Shows detected Python/Nmap paths and project/data locations. No system changes.

## Nmap (what it does)
Nmap is a network scanner used to discover hosts and observe open ports/services. CYBERNEX runs Nmap with controlled arguments and parses XML output (`-oX -`). It does **not** exploit services.

## AES vs DES (short)
| | DES | AES (this app) |
|---|---|---|
| Key size | 56-bit effective | 256-bit (AES-256) |
| Block size | 64-bit | 128-bit |
| Status | Obsolete / insecure | Modern standard |
| Mode here | CBC + PKCS#7 (demo) | GCM (confidentiality + integrity) |

AES-256-GCM also authenticates data (tag). A wrong password or tampered ciphertext fails verification. DES is kept only to demonstrate why modern crypto replaced it.

## Tests
```powershell
.\.venv\Scripts\Activate.ps1
python -m pytest -q
```
Tests cover: AES/DES round-trip + wrong password/tamper, risk analyzer rules, target validation/nmap detection, benchmark smoke.

## Known Limitations
- OS detection (`-O`) may require Administrator privileges and may not identify all hosts.
- Scanning is restricted to localhost/private ranges by default (by design).
- Risk analysis is rule-based (heuristic) — it flags potential risks, not confirmed vulnerabilities.
- DES benchmark runs in Python (PyCryptodome) so timings reflect the implementation, not raw hardware cipher speed; the fairness note is shown in the app/report.
- PDF embeds tables/summary (charts are shown in the UI).

## Demo Scenario (for viva)
1. Open app → Dashboard shows empty/real stats.
2. Scanner: scan `127.0.0.1` (Basic, then Service/Version) → see open ports.
3. Risk Analysis: load the scan → review risk levels/reasons/recommendations.
4. File Encryption: encrypt a small file with AES, decrypt it; show wrong-password failure; show DES warning.
5. Comparison: run benchmark → show table + chart + conclusion.
6. Reports: generate PDF and export CSV/JSON → open the generated files.

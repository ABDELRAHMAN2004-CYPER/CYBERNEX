# CYBERNEX — Team Task Distribution (5 Students)

## Goal
Deliver and explain a working Windows desktop cybersecurity lab app (Nmap scanning, risk analysis, AES/DES crypto, performance comparison, PDF reporting).

## Ground rules (all members)
- Do not claim a feature works unless you ran it.
- Do not scan public/unauthorized targets. Use `127.0.0.1` or an authorized private lab IP.
- Do not add fake data, fake scan results, or unnecessary features.
- Keep changes small; test after changes (`python -m pytest -q`).
- Never expose passwords/keys in screenshots/logs.

## Roles

### Student 1 — Project Lead / Integration & Demo
**Owns:** `main.py`, `ui/main_window.py`, `ui/dashboard.py`, `README.md`, demo flow.
**Responsibilities:**
- Run the full demo end-to-end before presentation.
- Explain project architecture (UI -> core -> DB) and data flow.
- Show Dashboard stats come from SQLite (real data).
- Coordinate timing and handoff between members.
**Must understand:**
- How to launch: `.\.venv\Scripts\Activate.ps1` then `python main.py`.
- Where data is stored (`cybernex.db`, `reports/`, `encrypted_files/`).
- Safety limits (local/private targets only, no exploitation).

### Student 2 — Network Scanning (Nmap)
**Owns:** `core/nmap_scanner.py`, `ui/scanner_page.py`.
**Responsibilities:**
- Demonstrate localhost scan (Basic and Service/Version; OS if admin available).
- Explain target validation and why public targets are blocked.
- Explain Nmap options used (`-sV`, `-O`, `-oX -`) and XML parsing.
**Must understand:**
- What an open port/service means (observed), and what Nmap does NOT do (no exploit).
- How errors/timeouts are handled.
- Where scan results are saved in DB.

### Student 3 — Risk Analysis & Database
**Owns:** `core/risk_analyzer.py`, `database/database.py`, `ui/risk_analysis_page.py`.
**Responsibilities:**
- Demonstrate loading a scan and generating risk findings.
- Explain rule-based scoring and the difference between *potential risk* and *confirmed vulnerability*.
- Explain DB tables and parameterized queries.
**Must understand:**
- Risk levels: LOW/MEDIUM/HIGH/CRITICAL and example rules (Telnet critical, SSH low, etc.).
- Why "open port != confirmed vulnerability".
- How findings are saved/recomputed per scan.

### Student 4 — Cryptography & Performance
**Owns:** `core/encryption_engine.py`, `core/performance_analyzer.py`, `ui/encryption_page.py`, `ui/comparison_page.py`.
**Responsibilities:**
- Demonstrate AES-256-GCM encrypt/decrypt and wrong-password failure.
- Demonstrate DES encrypt/decrypt and explain why DES is obsolete (56-bit effective key).
- Run benchmark (10KB/100KB/1MB/10MB) and explain chart/table.
**Must understand:**
- AES-GCM: PBKDF2 salt, random nonce, authentication tag (integrity).
- DES-CBC + PKCS#7: educational only.
- Fairness note: same machine/data; implementation timing includes overhead.

### Student 5 — Reporting, QA & Documentation
**Owns:** `core/report_generator.py`, `ui/reports_page.py`, `ui/settings_page.py`, `tests/`, `TESTING_REPORT.md`, `DEMO_GUIDE.md`.
**Responsibilities:**
- Demonstrate PDF/CSV/JSON export and open generated PDF.
- Explain what the report contains and that it uses real DB/scan data.
- Present test evidence (`21 passed`) and known limitations.
**Must understand:**
- How to run tests: `python -m pytest -v`.
- What was tested vs. not interactively tested (GUI manual clicks).
- Troubleshooting steps (venv activation, nmap path, admin for OS scan).

## Shared viva questions (everyone should be able to answer)
1. What does Nmap detect, and what does it NOT prove?
2. Why is AES-256-GCM preferred over DES?
3. What happens if the AES password is wrong or ciphertext is modified?
4. Where are scan results stored?
5. Why are public targets blocked?
6. What do the benchmark numbers measure?

## Quick demo handoff
1. Lead: intro + Dashboard.
2. Scanning: run Nmap scan.
3. Risk/DB: load findings and explain.
4. Crypto/Perf: AES/DES + benchmark.
5. QA/Reports: generate PDF + show tests/limitations. Lead closes.

# CYBERNEX — Demo Guide (University Practical)

## Before the demo (2 minutes)
1. Open PowerShell and go to the project:
   ```powershell
   cd D:\CYBERNEX
   .\.venv\Scripts\Activate.ps1
   python --version
   nmap --version
   ```
   Expected: Python 3.13.x, Nmap 7.99.x.
2. (Optional) If you want OS detection to work best, run PowerShell as Administrator.
3. Launch the app:
   ```powershell
   python main.py
   ```

## Demo flow (recommended 8–10 minutes)

### 1) Dashboard (30 sec)
- **Action:** Show the Dashboard page.
- **Say:** "Dashboard shows real statistics from the local SQLite database (no hardcoded numbers)."
- **Expected:** Stat cards (scans/hosts/ports/findings/benchmarks/reports) and Recent Scans table. On a fresh DB they may be zero.

### 2) Network Scanner — real Nmap scan (2 min)
- **Action:** Go to **Network Scanner**.
- **Input:** Target `127.0.0.1` (default), Scan type `Basic (top ports)`.
- **Click:** `Run Scan`.
- **Expected:** Progress/status updates; table shows open ports (e.g. 80/http, 135/msrpc, 445/microsoft-ds, 7070/realserver on this machine may vary). Log shows "Saved scan #...".
- **Action (optional):** Run `Service/Version detection (-sV)` on `127.0.0.1`.
- **Expected:** Version column fills (e.g. Microsoft IIS httpd 10.0 / Microsoft Windows RPC) where detectable.
- **Say:** "Scan uses Nmap via subprocess (no shell), parses XML output, and saves results to SQLite. Only localhost/private lab targets are allowed by default."

### 3) Risk Analysis (1–2 min)
- **Action:** Go to **Risk Analysis**, select the latest scan, click `Load / Analyze`.
- **Expected:** Table with Host, Port, Service, Version, Risk, Reason, Recommendation. Summary shows Total/Critical/High/Medium/Low.
- **Say:** "This is rule-based. An open port is an observed exposure/potential risk — not a confirmed vulnerability."
- **Point out:** HIGH/MEDIUM findings and concrete recommendations (e.g. restrict SMB/RPC, use HTTPS).

### 4) File Encryption — AES-256-GCM (2 min)
- **Action:** Go to **File Encryption**.
- **Input:** Algorithm `AES-256-GCM (secure)`, Mode `Encrypt`, pick a small test file (e.g. a `.txt`), choose output (auto-suggested), enter password.
- **Click:** `Run`.
- **Expected:** Success message; encrypted file saved (in `encrypted_files/` by default).
- **Action:** Switch Mode to `Decrypt`, select the encrypted file, set output, enter same password, click `Run`.
- **Expected:** Decrypted file created; content matches original.
- **Action (wrong password):** Try decrypt with wrong password.
- **Expected:** Error: "Decryption failed: wrong password or file was modified." (no corrupted output).
- **Say:** "AES-256-GCM uses PBKDF2-HMAC-SHA256, random salt + random nonce, and verifies the GCM authentication tag."

### 5) DES (educational comparison) (30 sec)
- **Action:** Switch Algorithm to `DES-CBC (obsolete, educational only)`, encrypt/decrypt a small file.
- **Expected:** Works, but UI shows DES warning.
- **Say:** "DES uses a 56-bit effective key and is obsolete/insecure. Included only to compare with AES."

### 6) DES vs AES Performance (1–2 min)
- **Action:** Go to **DES vs AES Comparison**. Click `Run Benchmark (10KB, 100KB, 1MB, 10MB)`.
- **Expected:** Table fills with real times/throughput/sizes; chart displays. Status shows saved to database.
- **Say:** "Measured on this machine, same data. AES-256 is the secure modern choice; DES is obsolete. Small-size timings include PBKDF2 overhead (implementation measurement)."

### 7) Security Report (1 min)
- **Action:** Go to **Security Reports**, select the scan, click `Generate PDF Report`.
- **Expected:** PDF saved (default `reports/`), success dialog, report appears in history table.
- **Action:** Open the PDF.
- **Expected:** Contains scan details, hosts/ports, risk findings, AES/DES comparison table, conclusion.
- **Optional:** Export CSV/JSON.

### 8) Close (10 sec)
- **Say:** "All data shown is real: scans from Nmap, risks from rule engine, crypto verified by tag/SHA-256, benchmarks measured locally, reports generated from DB records."

## Expected outputs (quick reference)
- Scan: host(s) up, open ports list, saved scan ID.
- Risk: findings with level/reason/recommendation; summary counts.
- AES decrypt (correct password): original content restored.
- AES decrypt (wrong password/tampered): error, no plaintext written as "success".
- Benchmark: 8 rows (4 sizes x 2 algorithms) + chart.
- Report: `.pdf` (and optional `.csv`/`.json`) in `reports/`.

## Troubleshooting
| Problem | Fix |
|---|---|
| `nmap` not found | Install Nmap/Npcap; confirm `nmap --version` in PowerShell. App also checks common Windows path. |
| Scan returns 0 hosts / timeout | Use `127.0.0.1`; ensure target is up; firewall may block. Try Basic scan first. |
| OS detection warning/error | Run PowerShell as Administrator; OS detection is best-effort. |
| "Target is not in an authorized..." | Use localhost or private lab IP (192.168.x.x / 10.x.x.x). Public targets are blocked by design. |
| Wrong password error | Re-enter correct password; ensure you selected the matching encrypted file and algorithm. |
| PySide6/matplotlib import error | Activate venv: `.\.venv\Scripts\Activate.ps1` then `pip install -r requirements.txt`. |
| App won't start | Run from project root: `cd D:\CYBERNEX`; use venv Python. |
| PDF not generated | Check `reports/` exists (it does) and you have write permission; pick a valid path. |

## Safety notes (mention if asked)
- Scans only authorized local/private targets. No exploitation/bruteforce/DoS.
- Nmap executed with argument list (`shell=False`).
- AES-256-GCM uses random nonce + auth tag; DES is educational only.
- Passwords/keys not stored or logged. SQL uses parameterized queries.


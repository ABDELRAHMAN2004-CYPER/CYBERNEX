# CYBERNEX — Testing Report

- **Testing date:** 2026-12-05
- **Project:** `D:\CYBERNEX` (existing project, not rebuilt)
- **Tester role:** QA / security review (automated + scripted GUI E2E + real local scans)

## 1. Environment

| Item | Result |
|---|---|
| OS | Windows (win32), Microsoft Windows 11 (scan OS fingerprint reported 11 24H2-25H2) |
| Python (system) | 3.13.14 |
| Python (venv) | 3.13.14 (`D:\CYBERNEX\.venv\Scripts\python.exe`) |
| Nmap | 7.991 (`C:\Program Files (x86)\Nmap\nmap.exe`) |
| Npcap | Service `npcap` **Running** |
| Dependencies (venv) | PySide6 6.12.1, pycryptodome 4.7.0, matplotlib 3.11.2, reportlab 5.1.3, pytest 9.2.0 (installed) |
| DB init | `database.database.init_db()` creates schema OK (verified) |
| Entry point | `main.py` (launches PySide6 `MainWindow`) |

## 2. Automated Tests

**Command:** `python -m pytest -v` (run in `D:\CYBERNEX` using venv)

**Baseline (existing tests):** 15 passed in 5.49s
**After adding coverage tests:** 21 passed in 3.75s

| Test | Status |
|---|---|
| `tests/test_encryption.py` (7) | PASS |
| `tests/test_performance.py` (1) | PASS |
| `tests/test_risk_analyzer.py` (2) | PASS |
| `tests/test_scanner.py` (5) | PASS |
| `tests/test_extra_coverage.py` (6, added during QA) | PASS |

**Missing coverage noted (before):** malformed/empty XML parsing, invalid scan profile, empty scan analysis, invalid AES input, public-IP rejection via `run_scan`. Added `tests/test_extra_coverage.py` (no source changes).

## 3. Module-by-Module Results

### A. Network Scanner — PASS
| Check | Status | Evidence |
|---|---|---|
| Valid localhost target | PASS | `validate_target('127.0.0.1')` / `localhost` accepted |
| Valid private lab IP validation | PASS | `validate_target('192.168.1.10')` accepted (not scanned; no authorized lab target provided) |
| Invalid IP/format | PASS | empty / injection (`127.0.0.1;rm -rf /`, `-sV ...`) rejected |
| Public IP rejection | PASS | `8.8.8.8`, `example.com` rejected by default (`allow_public=False`) |
| Invalid scan profile | PASS | `_build_args(...,'bad')` -> `ScanError` |
| Nmap not found handling | PASS | monkeypatched `_find_nmap` -> `ScanError` surfaced |
| Timeout handling | PASS | monkeypatched `subprocess.run` TimeoutExpired -> result.error=`Scan timed out...` |
| Malformed XML handling | PASS | `Failed to parse Nmap XML...` error set |
| Empty/incomplete XML handling | PASS | `Nmap returned no XML output.` error set |
| Open port/service/version parsing | PASS | real localhost service scan parsed ports/services/versions |
| OS detection failure handling | PARTIAL | No failure observed on this machine; code path handles nonzero return/stderr (reviewed). OS detection succeeded here. |
| DB persistence | PASS | scan + findings saved/loaded from SQLite (counts matched) |

**Real Nmap scans (localhost only):**
- Basic (`127.0.0.1`): 1 host up, 4 open ports: `80/tcp http`, `135/tcp msrpc`, `445/tcp microsoft-ds`, `7070/tcp realserver`.
- Service (`-sV`, `127.0.0.1`): versions observed: `80 http Microsoft IIS httpd 10.0`, `135 msrpc Microsoft Windows RPC`, `445 microsoft-ds`, `7070 realserver`.
- OS (`-O`, `127.0.0.1`): `Microsoft Windows 11 24H2 - 25H2` (accuracy 98), ports=4, no error.

### B. Risk Analyzer — PASS
| Check | Status | Evidence |
|---|---|---|
| LOW/MEDIUM/HIGH/CRITICAL | PASS | telnet/redis=CRITICAL, ftp/smb/mysql=HIGH, http=MEDIUM, ssh/ntp/https/unknown=LOW |
| Known service/port rules | PASS | rule table matched by service/port |
| Unknown services | PASS | default LOW "No specific rule matched" + recommendation |
| Missing service versions | PASS | "Version not observed; confirm exact software/version." appended |
| Multiple findings/hosts | PASS | 2 hosts, 10 findings summarized correctly |
| Risk summary counts | PASS | `{'LOW':4,'MEDIUM':1,'HIGH':3,'CRITICAL':2,'TOTAL':10}` |
| Recommendations | PASS | present per finding |
| Potential risk vs confirmed vuln | PASS | no "confirmed vulnerability" wording; reasons use observed/potential/exposure/depends language |

### C. Encryption Engine — PASS
| Check | Status | Evidence |
|---|---|---|
| AES encrypt/decrypt real file | PASS | 256KB random file round-trip |
| AES SHA-256 match | PASS | original == decrypted (True) |
| AES wrong password rejection | PASS | `CryptoError: Decryption failed...` |
| AES modified ciphertext rejection | PASS | rejected |
| AES modified auth tag rejection | PASS | tag byte flipped -> rejected |
| AES empty file | PASS | encrypt/decrypt OK, size 0 |
| AES large file | PASS | 2MB SHA-256 match (True) |
| AES invalid input | PASS | too-short input rejected |
| DES encrypt/decrypt | PASS | 50KB random file round-trip |
| DES SHA-256 match | PASS | True |
| DES wrong password | PASS | rejected |
| DES invalid ciphertext/padding | PASS | rejected (bad padding/corrupt) |
| Original files unchanged | PASS | hashes unchanged after operations |
| No silent overwrite of originals | PASS (UI) | UI checks output!=input and confirms overwrite; core `encrypt_file` writes to explicit output path (caller responsibility) |
| Passwords/keys not logged | PASS (review) | no logging of secrets; password fields masked in UI |
| AES secure random nonce+salt | PASS (review) | `get_random_bytes()` used for salt/nonce; fresh per encryption |
| DES marked obsolete/educational | PASS | warning in UI, notes in report/README/code |

### D. Performance Analyzer — PASS
| Check | Status | Evidence |
|---|---|---|
| Sizes 10KB/100KB/1MB/10MB | PASS | all measured |
| Encryption/decryption timing | PASS | real `perf_counter` measurements |
| Throughput calculations | PASS | MB/s computed |
| File size calculations | PASS | encrypted size recorded |
| AES and DES results | PASS | both present per size |
| Chart data consistency | PASS | GUI chart populated from same result set |
| No invented values | PASS | values from actual run |

**Benchmark results (real, this machine, Python/PyCryptodome, includes PBKDF2 per operation):**

| Algo | Size | Enc (ms) | Dec (ms) | Enc size (B) | Enc MB/s | Dec MB/s |
|---|---:|---:|---:|---:|---:|---:|
| AES | 10 KB | 224.698 | 167.585 | 10292 | 0.043 | 0.058 |
| DES | 10 KB | 134.197 | 131.736 | 10280 | 0.073 | 0.074 |
| AES | 100 KB | 133.805 | 132.143 | 102452 | 0.730 | 0.739 |
| DES | 100 KB | 136.648 | 137.106 | 102440 | 0.715 | 0.712 |
| AES | 1 MB | 133.696 | 136.770 | 1048628 | 7.480 | 7.312 |
| DES | 1 MB | 190.218 | 187.078 | 1048616 | 5.257 | 5.345 |
| AES | 10 MB | 146.236 | 146.923 | 10485812 | 68.383 | 68.063 |
| DES | 10 MB | 707.736 | 701.148 | 10485800 | 14.130 | 14.262 |

*Note:* small-size timings are dominated by PBKDF2 (200k iterations) because the benchmark measures the full encrypt/decrypt function; this is real but means small-file rows are not pure cipher-only comparisons. The app includes a fairness note ("implementation performance, not just raw cipher cost").

### E. Database — PASS
| Check | Status | Evidence |
|---|---|---|
| Init / tables | PASS | `init_db()` creates scans/hosts/ports/risk_findings/benchmarks/reports |
| Insert/read | PASS | scan/findings/benchmarks/reports saved and read back |
| Update (if applicable) | N/A | no update operation; findings use delete+insert per scan (by design) |
| Scan history persistence | PASS | list/get verified |
| Findings persistence | PASS | verified |
| Benchmark persistence | PASS | verified |
| Report metadata persistence | PASS | verified (code path); GUI report generation path also uses `save_report` |
| Parameterized SQL | PASS (review) | queries use `?` placeholders |
| Missing DB file handling | PARTIAL | SQLite creates file; missing tables cause `OperationalError` if `init_db` not called. App calls `init_db` on startup; edge case remains. |
| Corrupted DB handling | PARTIAL | `init_db` raises `sqlite3.DatabaseError` (not silently ignored). App would show error on startup; no graceful recovery UI. |

## 4. Report Generation — PASS
| Check | Status | Evidence |
|---|---|---|
| PDF generation | PASS | `_qa_reports/full.pdf` (5297 B), `empty.pdf` (3516 B), `%PDF-1.4` header |
| CSV export | PASS | header + 3 rows, content correct |
| JSON export | PASS | target/findings matched expected |
| Empty scan results | PASS | empty report generated |
| Multiple hosts/ports | PASS | 2 hosts / 3 ports in report |
| Risk findings included | PASS | CSV/JSON/PDF generated from findings |
| Benchmark results included | PASS | benchmark table included |
| Special chars/long names | PASS | `& < >` handled (escaped) in PDF |
| Output dir handling | PASS | `_ensure_dir()` creates dirs |
| Contents match DB | PASS | DB findings count matched (3) |
| PDF inspected | PARTIAL | header/size validated; content not visually rendered (no PDF viewer automation) |

QA temp report files created under `D:\CYBERNEX\_qa_reports` and removed after validation. No test artifacts left in `reports/`.

## 5. GUI End-to-End Testing — PARTIAL (scripted E2E + launch smoke)

**Launched:** `python main.py` via venv — process stayed alive (pid observed, ~4s) then was stopped. No immediate crash.

**Scripted GUI E2E (real `QApplication` + real `MainWindow`, offscreen Qt platform):** exercised actual widget/page handlers and real core/DB/report/crypto flows.

| Check | Status | Evidence |
|---|---|---|
| App starts without exceptions | PASS | `main.py` process alive; scripted MainWindow constructed |
| All pages open/navigate | PASS | 7 pages navigated |
| Dashboard stats real/refresh | PASS | scans/ports/findings updated after DB insert |
| Network Scanner page | PARTIAL | table population and real scan logic verified; live threaded scan button click not automated in GUI |
| Risk Analysis page | PASS | scan loaded, 4 findings, summary correct |
| File Encryption page | PASS | AES encrypt/decrypt SHA-256 match; DES encrypt/decrypt SHA-256 match; wrong password produced error dialog |
| DES vs AES Comparison page | PASS | benchmark rows populated (4 rows), chart drawn from real results |
| Security Reports page | PARTIAL | scan combo loaded; PDF/CSV/JSON generation verified programmatically; file-dialog clicks not automated |
| Settings page | PASS | shows Python/Nmap/DB paths |
| Input validation | PASS (code+unit) | target/password/output checks; dialogs captured in scripted run |
| Error messages understandable | PASS | wrong password / crypto errors surfaced |
| Long-running scan UI freeze | NOT TESTED (interactive) | scan uses QThread (code reviewed) but not observed interactively |
| Progress indicator updates | NOT TESTED (interactive) | signal wired (code reviewed) |
| File dialogs work | NOT TESTED (interactive) | QFileDialog used; not clicked interactively |
| Export buttons work | PARTIAL | underlying export functions + report DB save verified; button->dialog flow not clicked |

**Not interactively verified (no human/mouse GUI automation):** actual mouse clicks through dialogs/file pickers, visual layout/styling, progress bar animation during live scan, OS-detection/admin prompt behavior in UI.

## 6. Security Review

| Severity | Finding | File | Status |
|---|---|---|---|
| INFO | No `shell=True`, no `os.system`/`eval`/`exec` | codebase | PASS |
| INFO | Nmap invoked via `subprocess.run` with arg list | `core/nmap_scanner.py` | PASS |
| INFO | Target validation blocks injection chars and non-authorized/public targets by default | `core/nmap_scanner.py` | PASS |
| INFO | Parameterized SQL queries | `database/database.py` | PASS |
| INFO | AES-GCM uses `get_random_bytes()` for salt/nonce; tag verified via `decrypt_and_verify` | `core/encryption_engine.py` | PASS |
| INFO | Passwords not stored/logged; UI masks password | `ui/encryption_page.py`, core | PASS |
| LOW | `core` encrypt/decrypt functions overwrite output path if called directly (UI confirms; no protection in core API) | `core/encryption_engine.py` | ACCEPTED (UI guard present) |
| LOW | Missing/corrupted DB causes exception (no graceful recovery UI) | `database/database.py` / startup | NOT FIXED (minor; app initializes DB normally) |
| INFO | Benchmark includes PBKDF2 in per-operation timing (can mislead "cipher-only" interpretation) | `core/performance_analyzer.py` | DOCUMENTED (fairness note exists) |
| INFO | No public-target bypass found; `allow_public` defaults False and UI passes False | scanner/UI | PASS |

No shell injection, SQL injection, hardcoded secrets, or unsafe deserialization found.

## 7. Bugs Discovered / Fixed

| Bug | Severity | Fix | Status |
|---|---|---|---|
| None confirmed in source (functional) | - | - | N/A |

**Changes made (QA-safe):**
- Added `tests/test_extra_coverage.py` (6 tests) to cover malformed/empty XML, bad scan profile, empty scan, invalid AES input, public-IP rejection via run_scan. No source behavior changed.

No source files modified (no backups needed).

## 8. Final Validation Summary

| Area | Status |
|---|---|
| Environment validation | PASS |
| Automated tests (`pytest -v`) | PASS (21/21) |
| Network scanner (real localhost) | PASS |
| Risk analyzer | PASS |
| AES-256-GCM | PASS |
| DES-CBC | PASS |
| Performance benchmark (real) | PASS |
| Database | PASS (minor edge-case notes) |
| PDF/CSV/JSON reports | PASS |
| GUI E2E (scripted) | PARTIAL |
| GUI interactive (human) | NOT TESTED |
| Security review | PASS (no critical findings) |

## 9. Remaining Limitations / Not Tested
- Interactive GUI clicks (file dialogs, progress bar during live scan, visual styling) not manually verified.
- OS detection failure path not observed (OS detection succeeded on this machine); code handles it.
- Private-lab-IP scan not executed (no explicitly authorized lab target provided); validation accepts private ranges.
- DB corrupted/missing-table edge case not gracefully recovered in UI.
- Benchmark small-size rows dominated by PBKDF2 (documented).

## 10. Final Readiness Assessment

**FUNCTIONALLY READY** — Core functions work and were verified with real local scans, real crypto (SHA-256 matched), real benchmarks, real report generation, and scripted GUI E2E. Not marked DEMO READY because full interactive GUI click-through (file dialogs/progress/live threaded scan in a visible session) was not human-verified.


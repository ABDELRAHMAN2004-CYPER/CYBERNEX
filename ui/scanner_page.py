from __future__ import annotations

import ipaddress, socket, os, csv, json
from PySide6.QtCore import Qt, QThread, Signal, QObject, QTimer
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QComboBox,
    QTableWidget, QTableWidgetItem, QTextEdit, QMessageBox, QProgressBar, QCheckBox,
    QFileDialog, QSpinBox
)

from core.nmap_scanner import run_scan, ScanError, validate_target
from core.risk_analyzer import analyze_scan
from database import database as db


class ScanWorker(QObject):
    finished = Signal(object, object)  # scan_dict, findings
    error = Signal(str)
    progress = Signal(str)

    def __init__(self, target, scan_type, allow_public=False, ports="top-100", timing="T4", no_ping=True, proc_holder=None):
        super().__init__()
        self.target = target; self.scan_type = scan_type; self.allow_public = allow_public
        self.ports = ports; self.timing = timing; self.no_ping = no_ping; self.proc_holder = proc_holder

    def run(self):
        try:
            result = run_scan(self.target, self.scan_type, allow_public=self.allow_public,
                              progress_cb=self.progress.emit, ports=self.ports, timing=self.timing,
                              no_ping=self.no_ping, proc_holder=self.proc_holder)
            scan = result.to_dict()
            findings = [f.to_dict() for f in analyze_scan(scan)]
            self.finished.emit(scan, findings)
        except Exception as e:
            self.error.emit(str(e))


class ScannerPage(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        self._proc_holder = {}
        self._last_scan = None
        self._last_findings = []
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(10)

        title = QLabel("Network Scanner")
        title.setObjectName("PageTitle")
        sub = QLabel("Nmap-based local/lab scanning. Authorized private targets only by default.")
        sub.setObjectName("PageSubtitle")
        root.addWidget(title); root.addWidget(sub)

        form = QHBoxLayout()
        form.addWidget(QLabel("Target:"))
        self.target_input = QLineEdit("127.0.0.1")
        self.target_input.setPlaceholderText("127.0.0.1, 192.168.1.10, 192.168.1.0/24, or hostname")
        form.addWidget(self.target_input, 2)
        self.my_net_btn = QPushButton("My Network (/24)")
        self.my_net_btn.clicked.connect(self._fill_my_network)
        form.addWidget(self.my_net_btn)

        form.addWidget(QLabel("Profile:"))
        self.profile_combo = QComboBox()
        self.profile_combo.addItem("Custom", "custom")
        self.profile_combo.addItem("Quick (discovery/basic, T4, top-100)", "quick")
        self.profile_combo.addItem("Balanced (service, T4, top-100)", "balanced")
        self.profile_combo.addItem("Deep (service+OS, T3, top-1000)", "deep")
        self.profile_combo.currentIndexChanged.connect(self._apply_profile)
        form.addWidget(self.profile_combo)

        form.addWidget(QLabel("Type:"))
        self.type_combo = QComboBox()
        self.type_combo.addItem("Host Discovery (-sn)", "discovery")
        self.type_combo.addItem("Basic Scan (top ports)", "basic")
        self.type_combo.addItem("Service/Version (-sV)", "service")
        self.type_combo.addItem("OS + Service (-O -sV)", "os")
        self.type_combo.addItem("UDP top ports (-sU)", "udp")
        self.type_combo.setCurrentIndex(1)
        form.addWidget(self.type_combo)

        self.scan_btn = QPushButton("Run Scan"); self.scan_btn.setObjectName("AccentButton"); self.scan_btn.clicked.connect(self.start_scan)
        form.addWidget(self.scan_btn)
        self.stop_btn = QPushButton("Stop"); self.stop_btn.setObjectName("DangerButton"); self.stop_btn.clicked.connect(self.stop_scan); self.stop_btn.setEnabled(False)
        form.addWidget(self.stop_btn)
        root.addLayout(form)

        form2 = QHBoxLayout()
        form2.addWidget(QLabel("Ports:"))
        self.ports_combo = QComboBox()
        self.ports_combo.addItem("Top 100 (fast)", "top-100")
        self.ports_combo.addItem("Top 1000", "top-1000")
        self.ports_combo.addItem("Custom range/list", "custom")
        form2.addWidget(self.ports_combo)
        self.custom_ports = QLineEdit(); self.custom_ports.setPlaceholderText("e.g. 1-1024 or 80,443,8080"); self.custom_ports.setMaximumWidth(180)
        form2.addWidget(self.custom_ports)
        form2.addWidget(QLabel("Timing:"))
        self.timing_combo = QComboBox()
        self.timing_combo.addItem("T5 (very fast, aggressive)", "T5")
        self.timing_combo.addItem("T4 (fast)", "T4")
        self.timing_combo.addItem("T3 (normal)", "T3")
        self.timing_combo.addItem("T2 (slow/safer)", "T2")
        self.timing_combo.setCurrentIndex(1)
        form2.addWidget(self.timing_combo)
        self.ping_check = QCheckBox("Host discovery (-Pn off = ping first)"); self.ping_check.setChecked(False)
        form2.addWidget(self.ping_check)
        form2.addStretch(1)
        root.addLayout(form2)

        sched = QHBoxLayout()
        self.sched_check = QCheckBox("Auto re-scan while app is open every")
        self.sched_check.toggled.connect(self._toggle_schedule)
        sched.addWidget(self.sched_check)
        self.sched_mins = QSpinBox(); self.sched_mins.setRange(1, 240); self.sched_mins.setValue(30); self.sched_mins.setSuffix(" min")
        sched.addWidget(self.sched_mins)
        self.rerun_btn = QPushButton("Re-run last scan"); self.rerun_btn.clicked.connect(self.rerun_last)
        sched.addWidget(self.rerun_btn)
        self.export_hosts_btn = QPushButton("Export hosts CSV"); self.export_hosts_btn.clicked.connect(self.export_hosts_csv)
        sched.addWidget(self.export_hosts_btn)
        sched.addStretch(1)
        root.addLayout(sched)
        self._sched_timer = QTimer(self); self._sched_timer.timeout.connect(self._scheduled_scan)

        self.progress = QProgressBar(); self.progress.setRange(0,0); self.progress.setVisible(False); root.addWidget(self.progress)
        self.status_label = QLabel("Status: idle."); self.status_label.setObjectName("Hint"); root.addWidget(self.status_label)

        self.output = QTextEdit(); self.output.setReadOnly(True); self.output.setMaximumHeight(120)
        self.output.setPlaceholderText("Scan log / command output summary..."); root.addWidget(self.output)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Filter results:"))
        self.filter_input = QLineEdit(); self.filter_input.setPlaceholderText("type to filter by host/port/service/version...")
        self.filter_input.textChanged.connect(self._apply_filter)
        filter_row.addWidget(self.filter_input, 1)
        root.addLayout(filter_row)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Host", "Port", "Proto", "State", "Service", "Version", "OS"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        root.addWidget(self.table, 1)

        # History / diff
        hist = QHBoxLayout()
        hist.addWidget(QLabel("History:"))
        self.history_combo = QComboBox(); self.history_combo.setMinimumWidth(320)
        hist.addWidget(self.history_combo, 1)
        self.open_hist_btn = QPushButton("Open"); self.open_hist_btn.clicked.connect(self.open_selected_history)
        hist.addWidget(self.open_hist_btn)
        self.del_hist_btn = QPushButton("Delete"); self.del_hist_btn.setObjectName("DangerButton"); self.del_hist_btn.clicked.connect(self.delete_selected_history)
        hist.addWidget(self.del_hist_btn)
        hist.addWidget(QLabel("Diff A:"))
        self.diff_a = QComboBox(); self.diff_a.setMinimumWidth(180); hist.addWidget(self.diff_a)
        hist.addWidget(QLabel("B:"))
        self.diff_b = QComboBox(); self.diff_b.setMinimumWidth(180); hist.addWidget(self.diff_b)
        self.diff_btn = QPushButton("Diff"); self.diff_btn.clicked.connect(self.show_diff)
        hist.addWidget(self.diff_btn)
        root.addLayout(hist)

        self._load_settings()

    def _fill_my_network(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80)); ip = s.getsockname()[0]; s.close()
            net = ipaddress.ip_network(f"{ip}/24", strict=False)
            self.target_input.setText(str(net))
        except Exception:
            self.target_input.setText("192.168.1.0/24")

    def _apply_profile(self):
        p = self.profile_combo.currentData()
        if p == "quick":
            self.type_combo.setCurrentIndex(1); self.ports_combo.setCurrentIndex(0); self.timing_combo.setCurrentIndex(1)
        elif p == "balanced":
            self.type_combo.setCurrentIndex(2); self.ports_combo.setCurrentIndex(0); self.timing_combo.setCurrentIndex(1)
        elif p == "deep":
            self.type_combo.setCurrentIndex(3); self.ports_combo.setCurrentIndex(1); self.timing_combo.setCurrentIndex(2)

    def _load_settings(self):
        s = self.app.settings
        self.target_input.setText(s.value("scan/target", "127.0.0.1"))
        self.type_combo.setCurrentIndex(max(0, self.type_combo.findData(s.value("scan/type", "basic"))))
        self.ports_combo.setCurrentIndex(max(0, self.ports_combo.findData(s.value("scan/ports", "top-100"))))
        self.custom_ports.setText(s.value("scan/custom_ports", ""))
        self.timing_combo.setCurrentIndex(max(0, self.timing_combo.findData(s.value("scan/timing", "T4"))))
        self.ping_check.setChecked(s.value("scan/no_ping", "false") == "true")

    def _save_settings(self):
        s = self.app.settings
        s.setValue("scan/target", self.target_input.text().strip())
        s.setValue("scan/type", self.type_combo.currentData())
        s.setValue("scan/ports", self.ports_combo.currentData())
        s.setValue("scan/custom_ports", self.custom_ports.text().strip())
        s.setValue("scan/timing", self.timing_combo.currentData())
        s.setValue("scan/no_ping", "true" if self.ping_check.isChecked() else "false")

    def refresh(self):
        self._refresh_history()

    def _refresh_history(self):
        scans = db.list_scans(limit=100, db_path=self.app.db_path)
        for combo in (self.history_combo, self.diff_a, self.diff_b):
            combo.blockSignals(True); combo.clear()
        for s in scans:
            label = f"#{s['id']} | {s['target']} | {s['scan_type']} | {s['started_at']}"
            self.history_combo.addItem(label, s["id"])
            self.diff_a.addItem(label, s["id"])
            self.diff_b.addItem(label, s["id"])
        for combo in (self.history_combo, self.diff_a, self.diff_b):
            combo.blockSignals(False)

    def start_scan(self):
        target = self.target_input.text().strip()
        scan_type = self.type_combo.currentData()
        ports_sel = self.ports_combo.currentData()
        ports = self.custom_ports.text().strip() if ports_sel == "custom" else ports_sel
        if ports_sel == "custom" and not ports:
            QMessageBox.warning(self, "Invalid input", "Enter a custom port range/list or choose Top 100/1000."); return
        timing = self.timing_combo.currentData()
        no_ping = not self.ping_check.isChecked()
        try:
            validate_target(target, allow_public=False)
        except ScanError as e:
            QMessageBox.warning(self, "Invalid target", str(e)); return
        self._save_settings()
        self.scan_btn.setEnabled(False); self.stop_btn.setEnabled(True)
        self.progress.setVisible(True); self.status_label.setText("Status: scanning...")
        self.output.append(f"[{self._now()}] Starting {scan_type} scan on {target} (ports={ports}, {timing}, Pn={no_ping})")
        self.app.toast_status(f"Scanning {target}...")
        self._proc_holder = {}
        self._thread = QThread(self)
        self._worker = ScanWorker(target, scan_type, allow_public=False, ports=ports, timing=timing, no_ping=no_ping, proc_holder=self._proc_holder)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self.on_progress)
        self._worker.error.connect(self.on_error)
        self._worker.finished.connect(self.on_finished)
        self._worker.finished.connect(self._thread.quit)
        self._worker.error.connect(self._thread.quit)
        self._thread.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.start()

    def _now(self):
        from datetime import datetime
        return datetime.now().strftime("%H:%M:%S")

    def stop_scan(self):
        proc = getattr(self, "_proc_holder", {}).get("proc")
        if proc:
            try:
                self._proc_holder["cancelled"] = True
                proc.kill()
                self.output.append(f"[{self._now()}] Stop requested.")
            except Exception as e:
                self.output.append(f"[{self._now()}] Stop failed: {e}")

    def _apply_filter(self):
        text = (self.filter_input.text() or "").lower().strip()
        for r in range(self.table.rowCount()):
            row_text = " ".join((self.table.item(r, c).text() if self.table.item(r, c) else "") for c in range(self.table.columnCount())).lower()
            self.table.setRowHidden(r, bool(text) and text not in row_text)

    def on_progress(self, msg):
        self.status_label.setText(f"Status: {msg}")
        if "%" in msg or "elapsed" in msg.lower() or "Starting" in msg:
            self.output.append(f"[{self._now()}] {msg}")

    def on_error(self, msg):
        self.scan_btn.setEnabled(True); self.stop_btn.setEnabled(False); self.progress.setVisible(False)
        self.status_label.setText("Status: error.")
        self.output.append(f"[{self._now()}] ERROR: {msg}")
        QMessageBox.critical(self, "Scan error", msg)

    def on_finished(self, scan, findings):
        self.scan_btn.setEnabled(True); self.stop_btn.setEnabled(False); self.progress.setVisible(False)
        if scan.get("error") and not scan.get("hosts"):
            self.status_label.setText("Status: completed with errors.")
            self.output.append(f"[{self._now()}] {scan['error']}")
            QMessageBox.warning(self, "Scan finished with error", scan["error"])
        else:
            self.status_label.setText("Status: completed.")
            self.output.append(f"[{self._now()}] Completed. Hosts: {len(scan.get('hosts', []))}")

        try:
            scan_id = db.save_scan(scan, db_path=self.app.db_path)
            db.save_risk_findings(scan_id, findings, db_path=self.app.db_path)
            scan["id"] = scan_id
        except Exception as e:
            self.output.append(f"[{self._now()}] DB save failed: {e}")
            QMessageBox.warning(self, "Database warning", f"Scan completed but DB save failed:\n{e}")

        self._last_scan = scan; self._last_findings = findings
        self.populate_table(scan)
        self._refresh_history()
        self.app.risk_page.load_scan(scan, findings)
        self.app.reports_page.refresh()
        self.app.dashboard_page.refresh()
        self.app.toast_status("Scan saved to local database.")

    def populate_table(self, scan):
        rows = []
        for host in scan.get("hosts", []):
            ports = host.get("ports", [])
            if not ports:
                rows.append([host.get("ip",""), "", "", host.get("state",""), "", "", host.get("os_name","")])
            for p in ports:
                rows.append([host.get("ip",""), str(p.get("port","")), p.get("protocol",""), p.get("state",""),
                             p.get("service",""), p.get("version_display",""), host.get("os_name","")])
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, val in enumerate(row):
                item = QTableWidgetItem(val)
                if c == 1: item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                self.table.setItem(r, c, item)
        self.table.resizeColumnsToContents(); self._apply_filter()

    def rerun_last(self):
        s = self.app.settings
        if s.value("scan/target"):
            self.target_input.setText(s.value("scan/target"))
        self.start_scan()

    def open_selected_history(self):
        scan_id = self.history_combo.currentData()
        if not scan_id: return
        scan = db.get_scan(int(scan_id), self.app.db_path)
        findings = db.get_findings_for_scan(int(scan_id), self.app.db_path)
        if not scan:
            QMessageBox.warning(self, "Not found", "Scan not found."); return
        self._last_scan = scan; self._last_findings = findings
        self.populate_table(scan)
        self.output.append(f"[{self._now()}] Loaded scan #{scan_id} ({scan.get('target')})")
        self.app.risk_page.load_scan(scan, findings)
        self.app.toast_status(f"Loaded scan #{scan_id}")

    def delete_selected_history(self):
        scan_id = self.history_combo.currentData()
        if not scan_id: return
        if not self.app.confirm("Delete scan", f"Delete scan #{scan_id} and its findings?"): return
        db.delete_scan(int(scan_id), self.app.db_path)
        self._refresh_history(); self.app.dashboard_page.refresh(); self.app.risk_page.refresh(); self.app.reports_page.refresh()
        self.app.toast_status(f"Deleted scan #{scan_id}")

    def show_diff(self):
        a = self.diff_a.currentData(); b = self.diff_b.currentData()
        if not a or not b: return
        sa = db.get_scan(int(a), self.app.db_path); sb = db.get_scan(int(b), self.app.db_path)
        if not sa or not sb: return
        def ports_set(s):
            out=set()
            for h in s.get("hosts", []):
                for p in h.get("ports", []):
                    out.add((h.get("ip"), p.get("port"), p.get("protocol"), p.get("service")))
            return out
        A,B = ports_set(sa), ports_set(sb)
        added = sorted(B-A); removed = sorted(A-B)
        lines = [f"Diff #{a} -> #{b}", f"Added ({len(added)}):"]
        lines += [f"  + {x[0]}:{x[1]}/{x[2]} {x[3]}" for x in added[:200]]
        lines += [f"Removed ({len(removed)}):"]
        lines += [f"  - {x[0]}:{x[1]}/{x[2]} {x[3]}" for x in removed[:200]]
        msg = "\n".join(lines) if (added or removed) else "No difference in open ports/services."
        self.output.append(msg)
        QMessageBox.information(self, "Scan diff", msg[:4000])

    def export_hosts_csv(self):
        scan = self._last_scan
        if not scan:
            QMessageBox.warning(self, "No data", "Run or open a scan first."); return
        path, _ = QFileDialog.getSaveFileName(self, "Export hosts CSV", "hosts.csv", "CSV (*.csv)")
        if not path: return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["ip","hostname","state","os_name","os_accuracy","port","protocol","service","version"])
            w.writeheader()
            for h in scan.get("hosts", []):
                ports = h.get("ports", []) or [None]
                for p in ports:
                    row = {"ip":h.get("ip"),"hostname":h.get("hostname"),"state":h.get("state"),"os_name":h.get("os_name"),"os_accuracy":h.get("os_accuracy")}
                    if p:
                        row.update({"port":p.get("port"),"protocol":p.get("protocol"),"service":p.get("service"),"version":p.get("version_display","")})
                    w.writerow(row)
        QMessageBox.information(self, "Exported", f"Saved:\n{path}")

    def _toggle_schedule(self, on):
        if on:
            self._sched_timer.start(max(1, self.sched_mins.value()) * 60 * 1000)
            self.output.append(f"[{self._now()}] Scheduler enabled (every {self.sched_mins.value()} min, while app is open).")
        else:
            self._sched_timer.stop()
            self.output.append(f"[{self._now()}] Scheduler disabled.")

    def _scheduled_scan(self):
        if getattr(self, "_thread", None) and self._thread.isRunning():
            self.output.append(f"[{self._now()}] Scheduled scan skipped (scan already running).")
            return
        self.output.append(f"[{self._now()}] Scheduled scan triggered.")
        self.start_scan()

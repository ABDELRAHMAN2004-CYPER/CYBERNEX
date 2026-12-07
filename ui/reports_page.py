from __future__ import annotations

import os
from datetime import datetime

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QGroupBox, QTextEdit, QFileDialog, QMessageBox, QTableWidget, QTableWidgetItem
)
from PySide6.QtCore import Qt

from database import database as db
from core.risk_analyzer import analyze_scan
from core.performance_analyzer import comparison_summary
from core.report_generator import generate_pdf_report, export_scan_csv, export_scan_json


class ReportsPage(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(10)

        title = QLabel("Security Reports")
        title.setObjectName("PageTitle")
        sub = QLabel("Generate PDF/CSV/JSON reports from real scan and benchmark data.")
        sub.setObjectName("PageSubtitle")
        root.addWidget(title)
        root.addWidget(sub)

        box = QGroupBox("Report Source")
        h = QHBoxLayout(box)
        h.addWidget(QLabel("Scan:"))
        self.scan_combo = QComboBox()
        self.scan_combo.setMinimumWidth(500)
        h.addWidget(self.scan_combo, 1)
        h.addWidget(QLabel("Language:"))
        self.lang_combo = QComboBox()
        self.lang_combo.addItem("English", "en")
        self.lang_combo.addItem("Arabic labels", "ar")
        h.addWidget(self.lang_combo)
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        h.addWidget(self.refresh_btn)
        root.addWidget(box)

        btns = QHBoxLayout()
        self.pdf_btn = QPushButton("Generate PDF Report")
        self.pdf_btn.setObjectName("AccentButton")
        self.pdf_btn.clicked.connect(self.make_pdf)
        self.csv_btn = QPushButton("Export Scan CSV")
        self.csv_btn.clicked.connect(self.make_csv)
        self.json_btn = QPushButton("Export Scan JSON")
        self.json_btn.clicked.connect(self.make_json)
        btns.addWidget(self.pdf_btn)
        btns.addWidget(self.csv_btn)
        btns.addWidget(self.json_btn)
        btns.addStretch(1)
        root.addLayout(btns)

        self.status = QLabel("Status: ready.")
        self.status.setObjectName("Hint")
        root.addWidget(self.status)

        root.addWidget(QLabel("Generated Reports (history)"))
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["ID", "Created", "Type", "File"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        root.addWidget(self.table, 1)

    def refresh(self):
        current = self.scan_combo.currentData()
        self.scan_combo.blockSignals(True)
        self.scan_combo.clear()
        for s in db.list_scans(limit=100, db_path=self.app.db_path):
            label = f"#{s['id']} | {s['target']} | {s['scan_type']} | {s['started_at']}"
            self.scan_combo.addItem(label, s["id"])
        if current:
            idx = self.scan_combo.findData(current)
            if idx >= 0:
                self.scan_combo.setCurrentIndex(idx)
        self.scan_combo.blockSignals(False)
        self._load_reports()

    def _load_reports(self):
        rows = db.list_reports(limit=50, db_path=self.app.db_path)
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            vals = [row.get("id"), row.get("created_at"), row.get("report_type"), row.get("file_path")]
            for c, v in enumerate(vals):
                item = QTableWidgetItem(str(v))
                self.table.setItem(r, c, item)
        self.table.resizeColumnsToContents()

    def _get_scan_and_findings(self):
        scan_id = self.scan_combo.currentData()
        if not scan_id:
            return None, [], None
        scan = db.get_scan(scan_id, self.app.db_path)
        if not scan:
            return None, [], None
        findings = [f.to_dict() for f in analyze_scan(scan)]
        db.save_risk_findings(scan_id, findings, self.app.db_path)
        return scan, findings, scan_id

    def _default_name(self, ext):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        from core.paths import data_dir
        out_dir = os.path.join(data_dir(), "reports")
        os.makedirs(out_dir, exist_ok=True)
        return os.path.join(out_dir, f"cybernex_report_{ts}.{ext}")

    def make_pdf(self):
        scan, findings, scan_id = self._get_scan_and_findings()
        if not scan:
            QMessageBox.warning(self, "No scan", "Select a scan first (run a scan in Network Scanner).")
            return
        bench = db.list_benchmarks(limit=8, db_path=self.app.db_path)
        bench = list(reversed(bench[:8]))
        bench_clean = [{k: r.get(k) for k in ["algorithm", "size_label", "encrypt_ms", "decrypt_ms", "encrypted_size", "throughput_enc_mbps", "throughput_dec_mbps"]} for r in bench]
        default = self._default_name("pdf")
        out, _ = QFileDialog.getSaveFileName(self, "Save PDF report", default, "PDF (*.pdf)")
        if not out:
            return
        try:
            chart_path = None
            try:
                cp = getattr(self.app, "comparison_page", None)
                if cp and getattr(cp, "last_results", None):
                    from core.paths import data_dir
                    chart_dir = os.path.join(data_dir(), "reports")
                    os.makedirs(chart_dir, exist_ok=True)
                    chart_path = os.path.join(chart_dir, "_benchmark_chart.png")
                    cp.fig.savefig(chart_path, dpi=120, facecolor=cp.fig.get_facecolor())
            except Exception:
                chart_path = None
            path = generate_pdf_report(out, scan, findings, bench_clean, comparison_summary(), chart_path=chart_path, lang=self.lang_combo.currentData())
            db.save_report("PDF", path, scan_id=scan_id, notes="Security report", db_path=self.app.db_path)
            self.status.setText(f"Status: PDF saved to {path}")
            self._load_reports()
            self.app.dashboard_page.refresh()
            QMessageBox.information(self, "Report created", f"PDF report saved:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Report error", str(e))

    def make_csv(self):
        scan, findings, scan_id = self._get_scan_and_findings()
        if not scan:
            QMessageBox.warning(self, "No scan", "Select a scan first.")
            return
        default = self._default_name("csv")
        out, _ = QFileDialog.getSaveFileName(self, "Save CSV", default, "CSV (*.csv)")
        if not out:
            return
        try:
            path = export_scan_csv(scan, findings, out)
            db.save_report("CSV", path, scan_id=scan_id, notes="Scan export", db_path=self.app.db_path)
            self.status.setText(f"Status: CSV saved to {path}")
            self._load_reports()
            self.app.dashboard_page.refresh()
            QMessageBox.information(self, "Exported", f"CSV saved:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Export error", str(e))

    def make_json(self):
        scan, findings, scan_id = self._get_scan_and_findings()
        if not scan:
            QMessageBox.warning(self, "No scan", "Select a scan first.")
            return
        default = self._default_name("json")
        out, _ = QFileDialog.getSaveFileName(self, "Save JSON", default, "JSON (*.json)")
        if not out:
            return
        try:
            path = export_scan_json(scan, findings, out)
            db.save_report("JSON", path, scan_id=scan_id, notes="Scan export", db_path=self.app.db_path)
            self.status.setText(f"Status: JSON saved to {path}")
            self._load_reports()
            self.app.dashboard_page.refresh()
            QMessageBox.information(self, "Exported", f"JSON saved:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Export error", str(e))

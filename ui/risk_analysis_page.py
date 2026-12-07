from __future__ import annotations

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QComboBox, QPushButton,
    QTableWidget, QTableWidgetItem, QFileDialog, QMessageBox
)
from PySide6.QtCore import Qt

from database import database as db
from core.risk_analyzer import analyze_scan, summarize


class RiskAnalysisPage(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(10)

        title = QLabel("Risk Analysis")
        title.setObjectName("PageTitle")
        sub = QLabel("Rule-based potential-risk analysis from observed scan results. Open port ≠ confirmed vulnerability.")
        sub.setObjectName("PageSubtitle")
        root.addWidget(title)
        root.addWidget(sub)

        top = QHBoxLayout()
        top.addWidget(QLabel("Scan:"))
        self.scan_combo = QComboBox()
        self.scan_combo.setMinimumWidth(500)
        top.addWidget(self.scan_combo, 1)
        self.load_btn = QPushButton("Load / Analyze")
        self.load_btn.setObjectName("AccentButton")
        self.load_btn.clicked.connect(self.load_selected)
        top.addWidget(self.load_btn)
        self.export_csv_btn = QPushButton("Export CSV")
        self.export_csv_btn.clicked.connect(self.export_csv)
        top.addWidget(self.export_csv_btn)
        self.export_json_btn = QPushButton("Export JSON")
        self.export_json_btn.clicked.connect(self.export_json)
        top.addWidget(self.export_json_btn)
        root.addLayout(top)

        self.summary_label = QLabel("Summary: no data loaded.")
        self.summary_label.setObjectName("Hint")
        root.addWidget(self.summary_label)

        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(["Host", "Port", "Proto", "Service", "Version", "Risk", "Reason (potential)", "Recommendation"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        root.addWidget(self.table, 1)

        note = QLabel("Note: This is a transparent rule-based assessment for a lab project. It flags observed exposures/potential risks; it does not prove exploitability.")
        note.setWordWrap(True)
        note.setObjectName("Hint")
        root.addWidget(note)

    def refresh(self):
        current = self.scan_combo.currentData()
        self.scan_combo.blockSignals(True)
        self.scan_combo.clear()
        scans = db.list_scans(limit=100, db_path=self.app.db_path)
        for s in scans:
            label = f"#{s['id']} | {s['target']} | {s['scan_type']} | {s['started_at']} | ports:{s.get('open_port_count',0)}"
            self.scan_combo.addItem(label, s["id"])
        # restore selection
        if current:
            idx = self.scan_combo.findData(current)
            if idx >= 0:
                self.scan_combo.setCurrentIndex(idx)
        self.scan_combo.blockSignals(False)
        if self.scan_combo.count() == 0:
            self.summary_label.setText("Summary: no scans in database yet.")

    def load_selected(self):
        scan_id = self.scan_combo.currentData()
        if not scan_id:
            self.summary_label.setText("Summary: no scan selected.")
            return
        scan = db.get_scan(scan_id, self.app.db_path)
        if not scan:
            self.summary_label.setText("Scan not found.")
            return
        findings = [f.to_dict() for f in analyze_scan(scan)]
        # persist findings (recomputed) so DB matches rule engine
        db.save_risk_findings(scan_id, findings, self.app.db_path)
        self.load_scan(scan, findings)

    def load_scan(self, scan, findings):
        scan_id = scan.get("id")
        if scan_id:
            idx = self.scan_combo.findData(scan_id)
            if idx >= 0:
                self.scan_combo.setCurrentIndex(idx)
        self.current_findings = findings
        self.current_scan = scan
        total = len(findings)
        by = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        score_map = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
        score = 0
        for f in findings:
            lvl = f.get("risk_level", "LOW")
            by[lvl] = by.get(lvl, 0) + 1
            score += score_map.get(lvl, 1)
        self.summary_label.setText(
            f"Scan #{scan.get('id', '?')} ({scan.get('target')}) — Total: {total} | "
            f"Critical: {by['CRITICAL']} | High: {by['HIGH']} | Medium: {by['MEDIUM']} | Low: {by['LOW']} | Risk score: {score}"
        )
        self.table.setRowCount(len(findings))
        for r, f in enumerate(findings):
            vals = [f.get("host_ip"), f.get("port"), f.get("protocol"), f.get("service"), f.get("version"),
                    f.get("risk_level"), f.get("reason"), f.get("recommendation")]
            for c, v in enumerate(vals):
                item = QTableWidgetItem(str(v))
                if c == 5:
                    item.setTextAlignment(Qt.AlignCenter)
                    lvl = str(v)
                    # color hint via foreground
                    if lvl == "CRITICAL":
                        item.setForeground(Qt.red)
                    elif lvl == "HIGH":
                        item.setForeground(Qt.yellow)
                self.table.setItem(r, c, item)
        self.table.resizeColumnsToContents()
        self.table.resizeRowsToContents()

    def export_csv(self):
        findings = getattr(self, "current_findings", [])
        if not findings:
            QMessageBox.warning(self, "No data", "Load a scan first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export findings CSV", "risk_findings.csv", "CSV (*.csv)")
        if not path:
            return
        import csv
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["host_ip","port","protocol","service","version","risk_level","reason","recommendation"])
            w.writeheader()
            for r in findings:
                w.writerow({k: r.get(k, "") for k in w.fieldnames})
        QMessageBox.information(self, "Exported", f"CSV saved:\n{path}")

    def export_json(self):
        findings = getattr(self, "current_findings", [])
        if not findings:
            QMessageBox.warning(self, "No data", "Load a scan first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export findings JSON", "risk_findings.json", "JSON (*.json)")
        if not path:
            return
        import json
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"scan": getattr(self, "current_scan", {}), "findings": findings}, f, indent=2, ensure_ascii=False)
        QMessageBox.information(self, "Exported", f"JSON saved:\n{path}")

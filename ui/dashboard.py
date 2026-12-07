from __future__ import annotations

import os

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QGridLayout, QTableWidget, QTableWidgetItem
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure

from database import database as db


class StatCard(QFrame):
    def __init__(self, title: str, value: str = "0"):
        super().__init__()
        self.setObjectName("Card")
        lay = QVBoxLayout(self)
        self.t = QLabel(title)
        self.t.setObjectName("CardTitle")
        self.v = QLabel(value)
        self.v.setObjectName("CardValue")
        lay.addWidget(self.t)
        lay.addWidget(self.v)
        lay.addStretch(1)

    def set_value(self, value):
        self.v.setText(str(value))


class DashboardPage(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        header = QHBoxLayout()
        logo = QLabel()
        from core.paths import resource_path
        logo_path = resource_path("assets", "logo.png")
        if os.path.exists(logo_path):
            logo.setPixmap(QPixmap(logo_path).scaled(56, 56, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        header.addWidget(logo)
        title_box = QVBoxLayout()
        title = QLabel("Dashboard")
        title.setObjectName("PageTitle")
        sub = QLabel("Live overview from local scan history and benchmark data.")
        sub.setObjectName("PageSubtitle")
        title_box.addWidget(title)
        title_box.addWidget(sub)
        header.addLayout(title_box, 1)
        root.addLayout(header)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.card_scans = StatCard("Total Scans")
        self.card_hosts = StatCard("Hosts Discovered")
        self.card_ports = StatCard("Open Ports (Observed)")
        self.card_findings = StatCard("Risk Findings")
        self.card_critical = StatCard("Critical Findings")
        self.card_high = StatCard("High Findings")
        self.card_bench = StatCard("Benchmark Rows")
        self.card_reports = StatCard("Reports Generated")
        cards = [self.card_scans, self.card_hosts, self.card_ports, self.card_findings,
                 self.card_critical, self.card_high, self.card_bench, self.card_reports]
        for i, c in enumerate(cards):
            grid.addWidget(c, i // 4, i % 4)
        root.addLayout(grid)

        self.last_scan_label = QLabel("Last scan: none")
        self.last_scan_label.setObjectName("Hint")
        root.addWidget(self.last_scan_label)

        root.addWidget(QLabel("Recent Scans"))
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["ID", "Target", "Type", "Started", "Hosts", "Open Ports"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        root.addWidget(self.table, 1)

        self.fig = Figure(figsize=(5, 2.2), facecolor="#ffffff")
        self.canvas = FigureCanvas(self.fig)
        root.addWidget(self.canvas)

    def refresh(self):
        stats = db.get_stats(self.app.db_path)
        self.card_scans.set_value(stats.get("total_scans", 0))
        self.card_hosts.set_value(stats.get("total_hosts", 0))
        self.card_ports.set_value(stats.get("total_open_ports", 0))
        self.card_findings.set_value(stats.get("total_findings", 0))
        self.card_critical.set_value(stats.get("critical_findings", 0))
        self.card_high.set_value(stats.get("high_findings", 0))
        self.card_bench.set_value(stats.get("total_benchmarks", 0))
        self.card_reports.set_value(stats.get("total_reports", 0))
        last = stats.get("last_scan")
        if last:
            self.last_scan_label.setText(f"Last scan: {last.get('target')} ({last.get('scan_type')}) at {last.get('started_at')}")
        else:
            self.last_scan_label.setText("Last scan: none yet. Run a scan from the Network Scanner page.")

        scans = db.list_scans(limit=10, db_path=self.app.db_path)
        self.table.setRowCount(len(scans))
        for r, s in enumerate(scans):
            vals = [s.get("id"), s.get("target"), s.get("scan_type"), s.get("started_at"), s.get("host_count"), s.get("open_port_count")]
            for c, v in enumerate(vals):
                item = QTableWidgetItem(str(v))
                if c in (0, 4, 5):
                    item.setTextAlignment(Qt.AlignCenter)
                self.table.setItem(r, c, item)
        self.table.resizeColumnsToContents()
        self._draw_severity(stats)

    def _draw_severity(self, stats):
        self.fig.clear()
        self.fig.set_facecolor("#ffffff")
        ax = self.fig.add_subplot(111)
        ax.set_facecolor("#fbfdff")
        labels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        vals = [stats.get("critical_findings", 0), stats.get("high_findings", 0),
                max(stats.get("total_findings", 0) - stats.get("critical_findings", 0) - stats.get("high_findings", 0), 0), 0]
        try:
            conn = db.get_conn(self.app.db_path)
            rows = conn.execute("SELECT risk_level, COUNT(*) c FROM risk_findings GROUP BY risk_level").fetchall()
            conn.close()
            m = {r["risk_level"]: r["c"] for r in rows}
            vals = [m.get("CRITICAL",0), m.get("HIGH",0), m.get("MEDIUM",0), m.get("LOW",0)]
        except Exception:
            pass
        colors = ["#e05a5a", "#f0a35a", "#f2c94c", "#45b97c"]
        ax.bar(labels, vals, color=colors)
        ax.set_title("Risk Findings by Severity (real DB data)", color="#18344a", fontsize=9)
        ax.tick_params(colors="#344a5e", labelsize=8)
        for spine in ax.spines.values():
            spine.set_color("#ccd8e3")
        self.fig.tight_layout()
        self.canvas.draw()

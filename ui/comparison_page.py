from __future__ import annotations

from PySide6.QtCore import Qt, QThread, Signal, QObject
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTableWidget, QTableWidgetItem,
    QGroupBox, QTextEdit, QMessageBox, QComboBox, QFileDialog
)

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure

from core.performance_analyzer import run_benchmark, comparison_summary, SIZES
from database import database as db


class BenchWorker(QObject):
    finished = Signal(list)
    error = Signal(str)

    def __init__(self, sizes=None):
        super().__init__()
        self.sizes = sizes

    def run(self):
        try:
            results = run_benchmark(sizes=self.sizes)
            self.finished.emit([r.to_dict() for r in results])
        except Exception as e:
            self.error.emit(str(e))


class ComparisonPage(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        self._thread = None
        self._worker = None
        self.last_results = []

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(10)

        title = QLabel("DES vs AES Performance Comparison")
        title.setObjectName("PageTitle")
        sub = QLabel("Real measurements on this machine (same data, same environment). DES is obsolete; shown for education only.")
        sub.setObjectName("PageSubtitle")
        root.addWidget(title)
        root.addWidget(sub)

        top = QHBoxLayout()
        self.run_btn = QPushButton("Run Benchmark")
        self.run_btn.setObjectName("AccentButton")
        self.run_btn.clicked.connect(self.run_bench)
        top.addWidget(self.run_btn)
        top.addWidget(QLabel("Size set:"))
        self.size_set = QComboBox()
        self.size_set.addItem("Standard (10KB-10MB)", "standard")
        self.size_set.addItem("Quick (10KB-1MB)", "quick")
        top.addWidget(self.size_set)
        self.export_btn = QPushButton("Export CSV")
        self.export_btn.clicked.connect(self.export_csv)
        top.addWidget(self.export_btn)
        self.status = QLabel("Status: not run yet.")
        self.status.setObjectName("Hint")
        top.addWidget(self.status, 1)
        root.addLayout(top)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Algorithm", "Size", "Encrypt (ms)", "Decrypt (ms)", "Encrypted size (B)", "Enc MB/s", "Dec MB/s"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        root.addWidget(self.table)

        # Chart
        self.fig = Figure(figsize=(8, 3.5), facecolor="#ffffff")
        self.canvas = FigureCanvas(self.fig)
        root.addWidget(self.canvas, 1)

        self.summary = QTextEdit()
        self.summary.setReadOnly(True)
        self.summary.setMaximumHeight(140)
        root.addWidget(self.summary)
        self._set_summary_text()

    def refresh(self):
        # show latest benchmark rows if any and none in memory
        if not self.last_results:
            rows = db.list_benchmarks(limit=8, db_path=self.app.db_path)
            if rows:
                # show most recent batch (latest 8 rows = 4 sizes * 2 algos)
                rows = list(reversed(rows[:8]))
                self.last_results = rows
                self._populate(rows)
                self._draw_chart(rows)

    def _set_summary_text(self, extra=""):
        c = comparison_summary()
        text = (
            f"AES: {c['aes']['name']} | Key: {c['aes']['key_bits']} | Block: {c['aes']['block_size']} bits | {c['aes']['status']}\n"
            f"DES: {c['des']['name']} | Key: {c['des']['key_bits']} bits (effective) | Block: {c['des']['block_size']} bits | {c['des']['status']}\n"
            f"Fairness: {c['fairness_note']}\n"
        )
        if extra:
            text += "\n" + extra
        self.summary.setPlainText(text)

    def run_bench(self):
        sizes = None
        if self.size_set.currentData() == "quick":
            sizes = [("10 KB", 10*1024), ("100 KB", 100*1024), ("1 MB", 1024*1024)]
        self.run_btn.setEnabled(False)
        self.status.setText("Status: running benchmark...")
        self.app.toast_status("Running DES vs AES benchmark...")
        self._thread = QThread(self)
        self._worker = BenchWorker(sizes=sizes)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self.on_done)
        self._worker.error.connect(self.on_error)
        self._worker.finished.connect(self._thread.quit)
        self._worker.error.connect(self._thread.quit)
        self._thread.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.start()

    def on_error(self, msg):
        self.run_btn.setEnabled(True)
        self.status.setText("Status: error.")
        QMessageBox.critical(self, "Benchmark error", msg)

    def on_done(self, results):
        self.run_btn.setEnabled(True)
        self.last_results = results
        db.save_benchmark_results(results, self.app.db_path)
        self.app.last_benchmark_results = results
        self._populate(results)
        self._draw_chart(results)
        self.status.setText("Status: benchmark complete (saved to database).")
        # short conclusion
        # find 10MB rows
        big = [r for r in results if r.get("size_label") == "10 MB"]
        extra = ""
        if len(big) == 2:
            aes = next((r for r in big if r["algorithm"] == "AES"), None)
            des = next((r for r in big if r["algorithm"] == "DES"), None)
            if aes and des:
                extra = (f"10 MB sample: AES enc {aes['encrypt_ms']} ms / dec {aes['decrypt_ms']} ms; "
                         f"DES enc {des['encrypt_ms']} ms / dec {des['decrypt_ms']} ms. "
                         f"Security winner: AES (DES key space is too small).")
        self._set_summary_text(extra)
        self.app.toast_status("Benchmark complete.")
        self.app.dashboard_page.refresh()
        self.app.reports_page.refresh()

    def _populate(self, results):
        self.table.setRowCount(len(results))
        for r, row in enumerate(results):
            vals = [row.get("algorithm"), row.get("size_label"), row.get("encrypt_ms"), row.get("decrypt_ms"),
                    row.get("encrypted_size"), row.get("throughput_enc_mbps"), row.get("throughput_dec_mbps")]
            for c, v in enumerate(vals):
                item = QTableWidgetItem(str(v))
                if c >= 2:
                    item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                self.table.setItem(r, c, item)
        self.table.resizeColumnsToContents()

    def _draw_chart(self, results):
        self.fig.clear()
        self.fig.set_facecolor("#ffffff")
        ax = self.fig.add_subplot(111)
        ax.set_facecolor("#fbfdff")
        labels = [s[0] for s in SIZES]
        aes_enc = [next((r["encrypt_ms"] for r in results if r["algorithm"]=="AES" and r["size_label"]==lab), 0) for lab in labels]
        des_enc = [next((r["encrypt_ms"] for r in results if r["algorithm"]=="DES" and r["size_label"]==lab), 0) for lab in labels]
        x = range(len(labels))
        w = 0.35
        ax.bar([i - w/2 for i in x], aes_enc, width=w, label="AES encrypt (ms)", color="#1aa3d8")
        ax.bar([i + w/2 for i in x], des_enc, width=w, label="DES encrypt (ms)", color="#f0a35a")
        ax.set_xticks(list(x))
        ax.set_xticklabels(labels, color="#344a5e")
        ax.set_ylabel("Time (ms)", color="#344a5e")
        ax.set_title("Encryption Time by File Size (lower is faster)", color="#18344a")
        ax.tick_params(colors="#344a5e")
        for spine in ax.spines.values():
            spine.set_color("#ccd8e3")
        ax.legend(facecolor="#ffffff", edgecolor="#ccd8e3", labelcolor="#18344a")
        self.fig.tight_layout()
        self.canvas.draw()

    def export_csv(self):
        rows = self.last_results or []
        if not rows:
            QMessageBox.warning(self, "No data", "Run benchmark first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export benchmark CSV", "benchmark_results.csv", "CSV (*.csv)")
        if not path:
            return
        import csv
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["algorithm","size_label","size_bytes","encrypt_ms","decrypt_ms","encrypted_size","throughput_enc_mbps","throughput_dec_mbps"])
            w.writeheader()
            for r in rows:
                w.writerow({k: r.get(k, "") for k in w.fieldnames})
        QMessageBox.information(self, "Exported", f"CSV saved:\n{path}")

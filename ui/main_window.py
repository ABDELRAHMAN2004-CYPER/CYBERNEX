from __future__ import annotations

import os
import traceback
from datetime import datetime

from PySide6.QtCore import Qt, QThread, Signal, QObject, QSettings
from PySide6.QtGui import QPixmap, QIcon
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout, QLabel, QPushButton,
    QStackedWidget, QFrame, QMessageBox, QStatusBar
)

from database import database as db
from ui.styles import DARK_QSS
from ui.dashboard import DashboardPage
from ui.scanner_page import ScannerPage
from ui.risk_analysis_page import RiskAnalysisPage
from ui.encryption_page import EncryptionPage
from ui.comparison_page import ComparisonPage
from ui.reports_page import ReportsPage
from ui.settings_page import SettingsPage


class Worker(QObject):
    finished = Signal(object)
    error = Signal(str)
    progress = Signal(str)

    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs

    def run(self):
        try:
            if "progress_cb" in self.kwargs and self.kwargs["progress_cb"] is None:
                self.kwargs["progress_cb"] = self.progress.emit
            result = self.fn(*self.args, **self.kwargs)
            self.finished.emit(result)
        except Exception:
            self.error.emit(traceback.format_exc(limit=5))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CYBERNEX – Network Security & Encryption Lab")
        self.resize(1360, 820)
        from core.paths import resource_path
        icon_path = resource_path("assets", "logo_icon.png")
        if not os.path.exists(icon_path):
            icon_path = resource_path("assets", "logo.png")
        if os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))
        self.db_path = db.DEFAULT_DB
        db.init_db(self.db_path)
        self._threads = []
        self.settings = QSettings("CYBERNEX", "CYBERNEX")

        root = QWidget()
        self.setCentralWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.sidebar = self._build_sidebar()
        layout.addWidget(self.sidebar)

        self.stack = QStackedWidget()
        layout.addWidget(self.stack, 1)

        # Pages
        self.dashboard_page = DashboardPage(self)
        self.scanner_page = ScannerPage(self)
        self.risk_page = RiskAnalysisPage(self)
        self.encryption_page = EncryptionPage(self)
        self.comparison_page = ComparisonPage(self)
        self.reports_page = ReportsPage(self)
        self.settings_page = SettingsPage(self)

        self.pages = [
            ("Dashboard", self.dashboard_page),
            ("Network Scanner", self.scanner_page),
            ("Risk Analysis", self.risk_page),
            ("File Encryption", self.encryption_page),
            ("DES vs AES Comparison", self.comparison_page),
            ("Security Reports", self.reports_page),
            ("Settings", self.settings_page),
        ]
        for _, p in self.pages:
            self.stack.addWidget(p)

        self.nav_buttons = []
        for i, (name, _) in enumerate(self.pages):
            btn = QPushButton(name)
            btn.setObjectName("NavButton")
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, idx=i: self.switch_page(idx))
            self.sidebar_layout.addWidget(btn)
            self.nav_buttons.append(btn)
        self.sidebar_layout.addStretch(1)

        footer = QLabel("Local lab tool. Scan authorized targets only.")
        footer.setObjectName("Hint")
        footer.setWordWrap(True)
        footer.setStyleSheet("padding:10px; color:#7f9bb3;")
        self.sidebar_layout.addWidget(footer)

        self.status = QStatusBar()
        self.setStatusBar(self.status)
        self.status.showMessage("Ready.")

        self.setStyleSheet(DARK_QSS)
        self.switch_page(0)
        self.refresh_all()

    def _build_sidebar(self):
        side = QFrame()
        side.setObjectName("Sidebar")
        side.setFixedWidth(250)
        self.sidebar_layout = QVBoxLayout(side)
        self.sidebar_layout.setContentsMargins(0, 0, 0, 0)
        self.sidebar_layout.setSpacing(2)

        logo_row = QHBoxLayout()
        logo_row.setContentsMargins(10, 10, 10, 0)
        logo = QLabel()
        from core.paths import resource_path
        logo_path = resource_path("assets", "logo_small.png")
        if os.path.exists(logo_path):
            logo.setPixmap(QPixmap(logo_path).scaled(44, 44, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        logo_row.addWidget(logo)
        title_box = QVBoxLayout()
        title = QLabel("CYBERNEX")
        title.setObjectName("SidebarTitle")
        subtitle = QLabel("Security Lab Dashboard")
        subtitle.setObjectName("SidebarSubtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        logo_row.addLayout(title_box, 1)
        self.sidebar_layout.addLayout(logo_row)

        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        line.setStyleSheet("color:#d7e1ec;")
        self.sidebar_layout.addWidget(line)
        self.sidebar_layout.addSpacing(8)
        return side

    def switch_page(self, index: int):
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self.nav_buttons):
            btn.setProperty("active", i == index)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        # refresh page when opened
        page = self.pages[index][1]
        if hasattr(page, "refresh"):
            page.refresh()

    def refresh_all(self):
        for _, p in self.pages:
            if hasattr(p, "refresh"):
                try:
                    p.refresh()
                except Exception:
                    pass

    def run_task(self, fn, on_done, on_error=None, on_progress=None, *args, **kwargs):
        thread = QThread(self)
        worker = Worker(fn, *args, **kwargs)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.progress.connect(on_progress if on_progress else lambda s: None)
        def cleanup(result=None, err=None):
            thread.quit()
            thread.wait(2000)
            worker.deleteLater()
            thread.deleteLater()
            if thread in self._threads:
                self._threads.remove(thread)
        def done(result):
            cleanup(result=result)
            on_done(result)
        def fail(msg):
            cleanup(err=msg)
            if on_error:
                on_error(msg)
            else:
                QMessageBox.critical(self, "Error", msg)
        worker.finished.connect(done)
        worker.error.connect(fail)
        self._threads.append(thread)
        thread.start()
        return worker

    def toast_status(self, msg: str):
        self.status.showMessage(msg, 8000)

    def show_error(self, title: str, msg: str):
        QMessageBox.critical(self, title, msg)

    def show_info(self, title: str, msg: str):
        QMessageBox.information(self, title, msg)

    def confirm(self, title: str, msg: str) -> bool:
        return QMessageBox.question(self, title, msg, QMessageBox.Yes | QMessageBox.No) == QMessageBox.Yes

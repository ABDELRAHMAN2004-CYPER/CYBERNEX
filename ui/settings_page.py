from __future__ import annotations

import os
import shutil
import sys
import platform

from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel, QGroupBox, QTextEdit, QPushButton, QHBoxLayout
from PySide6.QtCore import Qt

from core.nmap_scanner import _find_nmap


class SettingsPage(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(10)

        title = QLabel("Settings / Environment")
        title.setObjectName("PageTitle")
        sub = QLabel("Environment info and project paths. No system changes are made here.")
        sub.setObjectName("PageSubtitle")
        root.addWidget(title)
        root.addWidget(sub)

        self.info = QTextEdit()
        self.info.setReadOnly(True)
        root.addWidget(self.info, 1)

        row = QHBoxLayout()
        btn = QPushButton("Refresh")
        btn.clicked.connect(self.refresh)
        row.addWidget(btn)
        row.addStretch(1)
        root.addLayout(row)

    def refresh(self):
        nmap = "Not found"
        try:
            nmap = _find_nmap()
        except Exception as e:
            nmap = f"Not found ({e})"
        from core.paths import data_dir
        db_path = os.path.abspath(self.app.db_path)
        base = data_dir()
        lines = [
            "CYBERNEX Environment",
            "=" * 40,
            f"Python: {sys.version.split()[0]} ({sys.executable})",
            f"Platform: {platform.platform()}",
            f"Nmap: {nmap}",
            f"Project root: {os.path.abspath(base)}",
            f"Database: {db_path}",
            f"Reports dir: {os.path.abspath(os.path.join(base, 'reports'))}",
            f"Scans dir: {os.path.abspath(os.path.join(base, 'scans'))}",
            f"Encrypted files dir: {os.path.abspath(os.path.join(base, 'encrypted_files'))}",
            "",
            "Security notes:",
            "- Scans are restricted to localhost/private/lab targets by default.",
            "- No exploitation or destructive actions are performed.",
            "- Passwords/keys are not stored or logged.",
            "- AES-256-GCM uses a fresh random nonce per encryption; GCM tag is verified on decrypt.",
            "- DES is included for educational comparison only (obsolete).",
        ]
        self.info.setPlainText("\n".join(lines))

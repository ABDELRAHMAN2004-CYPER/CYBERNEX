from __future__ import annotations

import os
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QComboBox,
    QFileDialog, QGroupBox, QTextEdit, QMessageBox
)
from PySide6.QtCore import Qt

from core.encryption_engine import encrypt_file, decrypt_file, CryptoError


class EncryptionPage(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(10)

        title = QLabel("File Encryption / Decryption")
        title.setObjectName("PageTitle")
        sub = QLabel("AES-256-GCM (recommended) and DES-CBC (educational/obsolete only). Password-derived keys (PBKDF2).")
        sub.setObjectName("PageSubtitle")
        root.addWidget(title)
        root.addWidget(sub)

        box = QGroupBox("Operation")
        v = QVBoxLayout(box)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Algorithm:"))
        self.algo = QComboBox()
        self.algo.addItem("AES-256-GCM (secure)", "AES")
        self.algo.addItem("DES-CBC (obsolete, educational only)", "DES")
        row1.addWidget(self.algo)
        row1.addWidget(QLabel("Mode:"))
        self.mode = QComboBox()
        self.mode.addItems(["Encrypt", "Decrypt"])
        row1.addWidget(self.mode)
        row1.addStretch(1)
        v.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("Input file:"))
        self.input_path = QLineEdit()
        self.input_path.setPlaceholderText("Select a file...")
        row2.addWidget(self.input_path, 1)
        browse_in = QPushButton("Browse")
        browse_in.clicked.connect(self.pick_input)
        row2.addWidget(browse_in)
        v.addLayout(row2)

        row3 = QHBoxLayout()
        row3.addWidget(QLabel("Output file:"))
        self.output_path = QLineEdit()
        self.output_path.setPlaceholderText("Choose output location (will not overwrite input)")
        row3.addWidget(self.output_path, 1)
        browse_out = QPushButton("Save As")
        browse_out.clicked.connect(self.pick_output)
        row3.addWidget(browse_out)
        v.addLayout(row3)

        row4 = QHBoxLayout()
        row4.addWidget(QLabel("Password:"))
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setPlaceholderText("Enter password (not stored)")
        row4.addWidget(self.password, 1)
        self.show_pw = QPushButton("Show")
        self.show_pw.setCheckable(True)
        self.show_pw.toggled.connect(lambda on: self.password.setEchoMode(QLineEdit.Normal if on else QLineEdit.Password))
        row4.addWidget(self.show_pw)
        v.addLayout(row4)
        self.pw_hint = QLabel("Password hint: use a long password (8+ chars).")
        self.pw_hint.setObjectName("Hint")
        self.password.textChanged.connect(self._update_pw_hint)
        v.addWidget(self.pw_hint)

        row5 = QHBoxLayout()
        self.run_btn = QPushButton("Run")
        self.run_btn.setObjectName("AccentButton")
        self.run_btn.clicked.connect(self.run_action)
        row5.addWidget(self.run_btn)
        self.gen_btn = QPushButton("Generate 1MB Test File")
        self.gen_btn.clicked.connect(self.generate_test_file)
        row5.addWidget(self.gen_btn)
        row5.addStretch(1)
        v.addLayout(row5)
        root.addWidget(box)

        self.warn = QLabel("DES warning: DES uses a 56-bit effective key and is insecure. Use only for learning/comparison.")
        self.warn.setObjectName("Warn")
        self.warn.setWordWrap(True)
        root.addWidget(self.warn)

        root.addWidget(QLabel("Log"))
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        root.addWidget(self.log, 1)

    def refresh(self):
        pass

    def _update_pw_hint(self, text):
        n = len(text or "")
        if n == 0:
            self.pw_hint.setText("Password hint: use a long password (8+ chars).")
        elif n < 8:
            self.pw_hint.setText("Password hint: weak (too short).")
        elif n < 12:
            self.pw_hint.setText("Password hint: ok, longer is better.")
        else:
            self.pw_hint.setText("Password hint: good length.")

    def generate_test_file(self):
        from core.paths import data_dir
        base_dir = os.path.join(data_dir(), "encrypted_files")
        os.makedirs(base_dir, exist_ok=True)
        path = os.path.join(base_dir, "sample_1mb_test.bin")
        if os.path.exists(path):
            if not self.app.confirm("Overwrite?", f"{path} exists. Overwrite?"):
                return
        with open(path, "wb") as f:
            f.write(os.urandom(1024 * 1024))
        self.input_path.setText(path)
        self._suggest_output()
        self.log.append(f"Generated test file: {path} (1 MB)")
        self.app.toast_status("Test file generated.")

    def pick_input(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select input file", os.path.expanduser("~"))
        if path:
            self.input_path.setText(path)
            self._suggest_output()

    def pick_output(self):
        path, _ = QFileDialog.getSaveFileName(self, "Select output file", os.path.expanduser("~"))
        if path:
            self.output_path.setText(path)

    def _suggest_output(self):
        inp = self.input_path.text().strip()
        if not inp:
            return
        algo = self.algo.currentData().lower()
        mode = self.mode.currentText().lower()
        from core.paths import data_dir
        base_dir = os.path.join(data_dir(), "encrypted_files")
        name = os.path.basename(inp)
        if mode == "encrypt":
            out = os.path.join(base_dir, name + f".{algo}.enc")
        else:
            # remove .enc if present
            out_name = name
            if out_name.endswith(".enc"):
                out_name = out_name[:-4]
            out = os.path.join(base_dir, "decrypted_" + out_name)
        self.output_path.setText(out)

    def run_action(self):
        inp = self.input_path.text().strip()
        out = self.output_path.text().strip()
        pw = self.password.text()
        algo = self.algo.currentData()
        mode = self.mode.currentText()
        if not inp:
            QMessageBox.warning(self, "Missing input", "Select an input file.")
            return
        if not out:
            QMessageBox.warning(self, "Missing output", "Choose an output file path.")
            return
        if os.path.abspath(inp) == os.path.abspath(out):
            QMessageBox.warning(self, "Unsafe output", "Output path must be different from input path.")
            return
        if not pw:
            QMessageBox.warning(self, "Missing password", "Enter a password.")
            return
        if os.path.exists(out):
            if not self.app.confirm("Overwrite?", f"Output file already exists:\n{out}\n\nOverwrite it?"):
                return

        try:
            if mode == "Encrypt":
                res = encrypt_file(inp, out, pw, algo)
                action = "Encrypted"
            else:
                res = decrypt_file(inp, out, pw, algo)
                action = "Decrypted"
            self.log.append(f"{action} ({algo}) | in: {res['input_size']} bytes | out: {res['output_size']} bytes | saved: {res['output_path']}")
            self.app.toast_status(f"{action} file saved: {out}")
            QMessageBox.information(self, "Success", f"{action} successfully.\n\nOutput: {out}")
        except CryptoError as e:
            self.log.append(f"ERROR ({algo} {mode}): {e}")
            QMessageBox.critical(self, "Crypto error", str(e))
        except Exception as e:
            self.log.append(f"ERROR: {e}")
            QMessageBox.critical(self, "Error", str(e))

import os
import sys

# Ensure project root is on sys.path when running as a script.
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from PySide6.QtWidgets import QApplication
from ui.main_window import MainWindow
from database import database as db


def main():
    db.init_db(db.DEFAULT_DB)
    app = QApplication(sys.argv)
    app.setApplicationName("CYBERNEX")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

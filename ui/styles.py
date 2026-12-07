"""QSS styles for CYBERNEX light theme."""

DARK_QSS = r"""
QWidget {
    background-color: #f5f7fb;
    color: #1f2d3d;
    font-family: "Segoe UI";
    font-size: 10pt;
}
QMainWindow { background-color: #f5f7fb; }
#Sidebar {
    background-color: #ffffff;
    border-right: 1px solid #d7e1ec;
}
#SidebarTitle {
    color: #0b6aa2;
    font-size: 20pt;
    font-weight: 700;
    padding: 10px;
}
#SidebarSubtitle {
    color: #6b7f92;
    font-size: 9pt;
    padding-left: 12px;
    padding-bottom: 10px;
}
QPushButton#NavButton {
    background-color: transparent;
    color: #334a5e;
    border: none;
    text-align: left;
    padding: 10px 14px;
    border-radius: 6px;
    margin: 2px 8px;
}
QPushButton#NavButton:hover { background-color: #eaf3fb; color: #0b6aa2; }
QPushButton#NavButton[active="true"] { background-color: #e3f1fa; color: #0b6aa2; border-left: 3px solid #1aa3d8; }
QPushButton {
    background-color: #ffffff;
    color: #1f2d3d;
    border: 1px solid #c8d7e5;
    padding: 8px 14px;
    border-radius: 6px;
}
QPushButton:hover { background-color: #f0f6fb; }
QPushButton:pressed { background-color: #e3eef7; }
QPushButton:disabled { background-color: #eef2f6; color: #8a98a6; border-color: #d7e1ec; }
QPushButton#AccentButton { background-color: #1487b8; border-color: #1487b8; color: white; font-weight: 600; }
QPushButton#AccentButton:hover { background-color: #0f759f; }
QPushButton#DangerButton { background-color: #fff1f1; border-color: #e8b3b3; color: #a33; }
QLineEdit, QComboBox, QSpinBox, QTextEdit, QPlainTextEdit {
    background-color: #ffffff;
    border: 1px solid #cfdbe7;
    border-radius: 5px;
    padding: 6px;
    selection-background-color: #cfe8f7;
}
QLineEdit:focus, QComboBox:focus, QTextEdit:focus, QPlainTextEdit:focus { border: 1px solid #1aa3d8; }
QTableWidget, QTableView {
    background-color: #ffffff;
    alternate-background-color: #f7fafd;
    gridline-color: #dbe6f0;
    border: 1px solid #d7e1ec;
    border-radius: 4px;
}
QHeaderView::section {
    background-color: #edf4f9;
    color: #24506f;
    padding: 6px;
    border: none;
    border-right: 1px solid #d7e1ec;
    border-bottom: 1px solid #d7e1ec;
    font-weight: 600;
}
QProgressBar {
    border: 1px solid #cfdbe7;
    border-radius: 5px;
    background-color: #ffffff;
    text-align: center;
}
QProgressBar::chunk { background-color: #1aa3d8; border-radius: 4px; }
QLabel#PageTitle { font-size: 18pt; font-weight: 700; color: #18344a; }
QLabel#PageSubtitle { color: #5f7488; font-size: 9.5pt; }
QFrame#Card {
    background-color: #ffffff;
    border: 1px solid #d7e1ec;
    border-radius: 10px;
}
QLabel#CardTitle { color: #607a8f; font-size: 9pt; }
QLabel#CardValue { color: #1487b8; font-size: 22pt; font-weight: 700; }
QLabel#Hint { color: #657a8d; font-size: 9pt; }
QLabel#Warn { color: #b56a00; }
QLabel#Error { color: #c0392b; }
QLabel#Ok { color: #1f8f5f; }
QGroupBox {
    border: 1px solid #d7e1ec;
    border-radius: 8px;
    margin-top: 10px;
    padding-top: 10px;
    font-weight: 600;
}
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #24506f; }
QScrollArea { border: none; }
QStatusBar { background-color: #ffffff; color: #607a8f; border-top: 1px solid #d7e1ec; }
"""

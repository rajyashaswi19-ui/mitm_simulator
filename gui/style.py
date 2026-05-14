DARK_STYLE = """
QMainWindow {
    background-color: #0d1117;
}
QWidget {
    background-color: #0d1117;
    color: #e6edf3;
    font-family: 'Segoe UI', sans-serif;
    font-size: 13px;
}
QTabWidget::pane {
    border: 1px solid #30363d;
    border-radius: 6px;
    background-color: #161b22;
}
QTabBar::tab {
    background: #21262d;
    color: #8b949e;
    padding: 8px 20px;
    border: 1px solid #30363d;
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 2px;
}
QTabBar::tab:selected {
    background: #161b22;
    color: #58a6ff;
    border-bottom: 2px solid #58a6ff;
}
QTabBar::tab:hover {
    color: #e6edf3;
}
QLineEdit {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 6px 10px;
    color: #e6edf3;
}
QLineEdit:focus {
    border: 1px solid #58a6ff;
}
QPushButton {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 7px 16px;
    color: #e6edf3;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #30363d;
    border-color: #58a6ff;
}
QPushButton#arp_btn {
    background-color: #1f3a5f;
    border-color: #58a6ff;
    color: #79c0ff;
}
QPushButton#arp_btn:hover {
    background-color: #2a4a7a;
}
QPushButton#dns_btn {
    background-color: #2a1f4e;
    border-color: #bc8cff;
    color: #d2a8ff;
}
QPushButton#dns_btn:hover {
    background-color: #3a2a6e;
}
QPushButton#stop_btn {
    background-color: #3d1a1a;
    border-color: #f85149;
    color: #ff7b72;
}
QPushButton#stop_btn:hover {
    background-color: #5a2020;
}
QPushButton#save_btn {
    background-color: #1a3a2a;
    border-color: #3fb950;
    color: #56d364;
}
QPushButton#save_btn:hover {
    background-color: #1f4f35;
}
QLabel {
    color: #8b949e;
    font-size: 12px;
}
QScrollBar:vertical {
    background: #161b22;
    width: 8px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #30363d;
    border-radius: 4px;
    min-height: 20px;
}
QScrollBar::handle:vertical:hover {
    background: #58a6ff;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QComboBox {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 6px 10px;
    color: #e6edf3;
}
QComboBox:focus {
    border: 1px solid #58a6ff;
}
"""

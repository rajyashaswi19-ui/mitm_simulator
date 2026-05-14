import os
import json
from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QLabel
)
from gui.style import DARK_STYLE
from gui.config_tab import ConfigTab
from gui.attacks_tab import AttacksTab
from gui.logs_tab import LogsTab


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("MITM Simulator")
        self.setGeometry(200, 100, 960, 700)
        self.setStyleSheet(DARK_STYLE)
        self.attack_thread = None

        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # ── Header ──────────────────────────────────────────────────────
        header = QWidget()
        header.setStyleSheet("background-color: #161b22; border-bottom: 1px solid #30363d;")
        header.setFixedHeight(50)
        hrow = QHBoxLayout(header)
        hrow.setContentsMargins(16, 0, 16, 0)

        title = QLabel("⚔  MITM Simulator")
        title.setStyleSheet("color: #e6edf3; font-size: 16px; font-weight: bold;")
        hrow.addWidget(title)
        hrow.addStretch()

        self.status_label = QLabel("● Idle")
        self.status_label.setStyleSheet("color: #8b949e; font-size: 12px; font-weight: bold;")
        hrow.addWidget(self.status_label)

        main_layout.addWidget(header)

        # ── Tabs ─────────────────────────────────────────────────────────
        tabs = QTabWidget()
        tabs.setDocumentMode(True)

        self.config_tab  = ConfigTab(self)
        self.attacks_tab = AttacksTab(self)
        self.logs_tab    = LogsTab()

        tabs.addTab(self.config_tab,  "⚙  Config")
        tabs.addTab(self.attacks_tab, "⚡  Attacks")
        tabs.addTab(self.logs_tab,    "📋  Logs")

        main_layout.addWidget(tabs, 1)

    # ------------------------------------------------------------------ #
    #  load_config — injects sudo password from UI (never from disk)      #
    # ------------------------------------------------------------------ #
    def load_config(self):
        try:
            with open("config.json", "r") as f:
                config = json.load(f)
        except Exception:
            config = {
                "victim_ip": "", "router_ip": "",
                "interface": "eth0", "sudo_password": "",
                "dns_spoof_domains": "*", "dns_redirect_ip": "",
            }

        # Inject password from UI field — it is never written to disk
        config["sudo_password"] = self.config_tab.get_sudo_password()
        return config

    # ------------------------------------------------------------------ #
    #  add_log — thread-safe, logs to file and UI                         #
    # ------------------------------------------------------------------ #
    def add_log(self, text):
        self.logs_tab.append_log(text)
        os.makedirs("logs", exist_ok=True)
        try:
            with open("logs/app.log", "a") as f:
                f.write(text + "\n")
        except OSError:
            pass

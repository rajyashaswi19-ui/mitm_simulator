import json
import re
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QFormLayout, QLineEdit,
    QPushButton, QLabel, QHBoxLayout, QListWidget,
    QListWidgetItem, QMessageBox
)
from PyQt5.QtCore import Qt


IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
DOMAIN_RE = re.compile(r"^(\*\.)?([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$|^\*$")


class ConfigTab(QWidget):
    def __init__(self, parent):
        super().__init__()
        self.parent = parent

        layout = QVBoxLayout()
        layout.setSpacing(14)
        layout.setContentsMargins(20, 20, 20, 20)

        # ── Network section ──────────────────────────────────────────────
        net_header = self._section_label("🌐  Network Configuration")
        layout.addWidget(net_header)

        net_form = QFormLayout()
        net_form.setSpacing(10)

        self.victim_ip     = QLineEdit("192.168.1.101")
        self.router_ip     = QLineEdit("192.168.1.1")
        self.interface     = QLineEdit("eth0")
        self.sudo_password = QLineEdit()
        self.sudo_password.setEchoMode(QLineEdit.Password)
        self.sudo_password.setPlaceholderText("Required for bettercap / sysctl")

        for lbl_text, widget, tip in [
            ("Victim IP",      self.victim_ip,     "Target machine's IPv4 address"),
            ("Router IP",      self.router_ip,     "Gateway / router IPv4 address"),
            ("Interface",      self.interface,     "Network interface (eth0, wlan0, etc.)"),
            ("Sudo Password",  self.sudo_password, "Used only at runtime, never stored in plaintext"),
        ]:
            lbl = QLabel(lbl_text)
            lbl.setStyleSheet("color: #8b949e; font-size: 12px;")
            lbl.setToolTip(tip)
            net_form.addRow(lbl, widget)

        layout.addLayout(net_form)

        # ── DNS Spoof section ────────────────────────────────────────────
        dns_header = self._section_label("🔀  DNS Spoof Targets")
        layout.addWidget(dns_header)

        dns_info = QLabel(
            "Add domains to redirect. Use * to spoof ALL domains, or specific ones like\n"
            "google.com, *.facebook.com  →  all resolved to the Redirect IP below."
        )
        dns_info.setStyleSheet("color: #6e7681; font-size: 11px;")
        dns_info.setWordWrap(True)
        layout.addWidget(dns_info)

        # Domain entry row
        domain_row = QHBoxLayout()
        self.domain_input = QLineEdit()
        self.domain_input.setPlaceholderText("e.g. google.com  or  *.facebook.com  or  *")
        self.domain_input.returnPressed.connect(self._add_domain)
        domain_row.addWidget(self.domain_input, 1)

        add_domain_btn = QPushButton("+ Add")
        add_domain_btn.setObjectName("save_btn")
        add_domain_btn.setFixedWidth(70)
        add_domain_btn.setFixedHeight(32)
        add_domain_btn.clicked.connect(self._add_domain)
        domain_row.addWidget(add_domain_btn)
        layout.addLayout(domain_row)

        # Domain list
        self.domain_list = QListWidget()
        self.domain_list.setFixedHeight(110)
        self.domain_list.setStyleSheet("""
            QListWidget {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 6px;
                color: #c9d1d9;
                font-family: monospace;
                font-size: 12px;
            }
            QListWidget::item:selected {
                background-color: #21262d;
                color: #58a6ff;
            }
        """)
        layout.addWidget(self.domain_list)

        rm_btn = QPushButton("✕  Remove Selected Domain")
        rm_btn.setFixedHeight(28)
        rm_btn.clicked.connect(self._remove_domain)
        rm_btn.setStyleSheet(
            "QPushButton { color: #f85149; border-color: #f85149; font-size: 11px; }"
            "QPushButton:hover { background-color: #3d1a1a; }"
        )
        layout.addWidget(rm_btn)

        # Redirect IP
        redirect_form = QFormLayout()
        redirect_form.setSpacing(8)
        self.redirect_ip = QLineEdit()
        self.redirect_ip.setPlaceholderText("e.g. 192.168.1.50  (attacker machine IP)")
        redirect_lbl = QLabel("Redirect IP")
        redirect_lbl.setStyleSheet("color: #8b949e; font-size: 12px;")
        redirect_lbl.setToolTip("DNS replies will point victims to this IP")
        redirect_form.addRow(redirect_lbl, self.redirect_ip)
        layout.addLayout(redirect_form)

        # ── Save button ──────────────────────────────────────────────────
        layout.addSpacing(6)
        save_btn = QPushButton("💾  Save Configuration")
        save_btn.setObjectName("save_btn")
        save_btn.clicked.connect(self.save_config)
        save_btn.setFixedHeight(36)
        layout.addWidget(save_btn)
        layout.addStretch()

        self.setLayout(layout)
        self._load_existing_config()

    # ------------------------------------------------------------------ #
    #  Helpers                                                             #
    # ------------------------------------------------------------------ #
    def _section_label(self, text):
        lbl = QLabel(text)
        lbl.setStyleSheet(
            "color: #e6edf3; font-size: 13px; font-weight: bold; "
            "border-bottom: 1px solid #30363d; padding-bottom: 4px;"
        )
        return lbl

    def _add_domain(self):
        raw = self.domain_input.text().strip().lower()
        if not raw:
            return
        if raw != "*" and not DOMAIN_RE.match(raw):
            QMessageBox.warning(self, "Invalid Domain",
                f"'{raw}' is not a valid domain.\nExamples: google.com, *.facebook.com, *")
            return
        # Prevent duplicates
        existing = [self.domain_list.item(i).text()
                    for i in range(self.domain_list.count())]
        if raw in existing:
            self.domain_input.clear()
            return
        item = QListWidgetItem(f"  🔀  {raw}")
        item.setData(Qt.UserRole, raw)
        self.domain_list.addItem(item)
        self.domain_input.clear()

    def _remove_domain(self):
        for item in self.domain_list.selectedItems():
            self.domain_list.takeItem(self.domain_list.row(item))

    def _get_domains(self):
        return [
            self.domain_list.item(i).data(Qt.UserRole)
            for i in range(self.domain_list.count())
        ]

    def _load_existing_config(self):
        """Pre-fill fields from saved config.json on startup."""
        try:
            with open("config.json", "r") as f:
                cfg = json.load(f)
            self.victim_ip.setText(cfg.get("victim_ip", "192.168.1.101"))
            self.router_ip.setText(cfg.get("router_ip", "192.168.1.1"))
            self.interface.setText(cfg.get("interface", "eth0"))
            self.redirect_ip.setText(cfg.get("dns_redirect_ip", ""))
            for domain in cfg.get("dns_spoof_domains_list", []):
                item = QListWidgetItem(f"  🔀  {domain}")
                item.setData(Qt.UserRole, domain)
                self.domain_list.addItem(item)
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    #  Save — password NOT written to disk                                 #
    # ------------------------------------------------------------------ #
    def save_config(self):
        victim = self.victim_ip.text().strip()
        router = self.router_ip.text().strip()
        iface  = self.interface.text().strip()
        redir  = self.redirect_ip.text().strip()

        errors = []
        if not IP_RE.match(victim):
            errors.append(f"• Victim IP '{victim}' is not valid")
        if not IP_RE.match(router):
            errors.append(f"• Router IP '{router}' is not valid")
        if not iface:
            errors.append("• Interface cannot be empty")
        if redir and not IP_RE.match(redir):
            errors.append(f"• Redirect IP '{redir}' is not valid")

        if errors:
            QMessageBox.critical(self, "Validation Error", "\n".join(errors))
            return

        domains = self._get_domains()
        dns_spoof_str = ",".join(domains) if domains else "*"

        config = {
            "victim_ip":             victim,
            "router_ip":             router,
            "interface":             iface,
            "sudo_password":         "",          # ← NEVER saved to disk
            "dns_spoof_domains":     dns_spoof_str,
            "dns_spoof_domains_list": domains,
            "dns_redirect_ip":       redir,
        }
        with open("config.json", "w") as f:
            json.dump(config, f, indent=4)

        self.parent.add_log("✅ Config Saved")
        self.parent.status_label.setText("● Config saved")
        self.parent.status_label.setStyleSheet(
            "color: #56d364; font-size: 12px; font-weight: bold;"
        )

    def get_sudo_password(self):
        """Called by MainWindow.load_config() to inject at runtime only."""
        return self.sudo_password.text()

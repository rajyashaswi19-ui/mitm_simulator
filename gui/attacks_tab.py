from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QPushButton, QLabel, QMessageBox
)
from gui.attack_thread import AttackThread, BETTERCAP_AVAILABLE


class AttacksTab(QWidget):
    def __init__(self, parent):
        super().__init__()
        self.parent = parent

        layout = QVBoxLayout()
        layout.setSpacing(12)
        layout.setContentsMargins(20, 20, 20, 20)

        header = QLabel("Attack Modules")
        header.setStyleSheet(
            "color: #e6edf3; font-size: 15px; font-weight: bold; margin-bottom: 8px;"
        )
        layout.addWidget(header)

        # Bettercap warning banner
        if not BETTERCAP_AVAILABLE:
            warn = QLabel(
                "⚠  bettercap not found — install it with:  sudo apt install bettercap\n"
                "   Attacks will fail until bettercap is available."
            )
            warn.setWordWrap(True)
            warn.setStyleSheet(
                "color: #e3b341; background-color: #3a2a10; border: 1px solid #e3b341; "
                "border-radius: 6px; padding: 8px; font-size: 11px;"
            )
            layout.addWidget(warn)

        arp_card = self._make_attack_card(
            "ARP Spoofing", "⚡",
            "Poisons ARP cache on victim AND router (full-duplex).\n"
            "Enables kernel ip_forward so victim keeps internet access.\n"
            "Configure Victim IP, Router IP and Interface in the Config tab.",
            "arp_btn", "arp_spoof"
        )
        layout.addWidget(arp_card)

        dns_card = self._make_attack_card(
            "DNS Spoofing", "🔀",
            "Redirects DNS queries to attacker-controlled IP.\n"
            "Auto-starts ARP spoof first to gain MITM position.\n"
            "Set target domains and Redirect IP in the Config tab.",
            "dns_btn", "dns_spoof"
        )
        layout.addWidget(dns_card)

        stop_btn = QPushButton("■  STOP ALL ATTACKS")
        stop_btn.setObjectName("stop_btn")
        stop_btn.clicked.connect(self.stop_attack)
        stop_btn.setFixedHeight(38)
        layout.addWidget(stop_btn)
        layout.addStretch()

        self.setLayout(layout)

    # ------------------------------------------------------------------ #
    def _make_attack_card(self, title, icon, description, btn_id, attack_key):
        card = QWidget()
        card.setStyleSheet("""
            QWidget {
                background-color: #21262d;
                border: 1px solid #30363d;
                border-radius: 8px;
            }
        """)
        vlay = QVBoxLayout(card)
        vlay.setContentsMargins(16, 12, 16, 12)
        vlay.setSpacing(6)

        title_lbl = QLabel(f"{icon}  {title}")
        title_lbl.setStyleSheet(
            "color: #e6edf3; font-size: 13px; font-weight: bold; "
            "background: transparent; border: none;"
        )
        desc_lbl = QLabel(description)
        desc_lbl.setStyleSheet(
            "color: #8b949e; font-size: 11px; background: transparent; border: none;"
        )
        desc_lbl.setWordWrap(True)

        btn = QPushButton(f"Launch {title}")
        btn.setObjectName(btn_id)
        btn.clicked.connect(lambda checked, k=attack_key: self.start_attack(k))
        btn.setFixedHeight(32)

        vlay.addWidget(title_lbl)
        vlay.addWidget(desc_lbl)
        vlay.addWidget(btn)
        return card

    # ------------------------------------------------------------------ #
    def start_attack(self, attack_type):
        # Guard: stop existing attack before starting a new one
        if self.parent.attack_thread and self.parent.attack_thread.isRunning():
            reply = QMessageBox.question(
                self, "Attack Running",
                "An attack is already running.\nStop it and start the new one?",
                QMessageBox.Yes | QMessageBox.No
            )
            if reply == QMessageBox.No:
                return
            self.parent.attack_thread.stop_attack()
            self.parent.attack_thread.wait(3000)

        thread = AttackThread(self.parent)
        thread.attack_type = attack_type
        thread.log_signal.connect(self.parent.add_log)
        thread.finished.connect(self._on_attack_finished)
        self.parent.attack_thread = thread
        thread.start()

        label = attack_type.replace("_", " ").title()
        self.parent.status_label.setText(f"● {label} running...")
        self.parent.status_label.setStyleSheet(
            "color: #e3b341; font-size: 12px; font-weight: bold;"
        )

    def stop_attack(self):
        if self.parent.attack_thread:
            self.parent.attack_thread.stop_attack()
        self._set_idle()

    def _on_attack_finished(self):
        self._set_idle()

    def _set_idle(self):
        self.parent.status_label.setText("● Idle")
        self.parent.status_label.setStyleSheet(
            "color: #8b949e; font-size: 12px; font-weight: bold;"
        )

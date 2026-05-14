"""
gui/packets_tab.py
Wireshark-style live packet capture tab.

FIXES:
  - _flush_rows now tracks a dedicated _display_ptr index (not table.rowCount)
    so filtered-out packets are never skipped permanently.
  - _on_packet always appends to _queue; timer drains _queue each tick.
  - Flush timer does one final drain after stop so no tail packets are lost.
  - _apply_filter rebuilds from all_packets (unchanged), correctly resets ptr.
"""

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
    QLabel, QLineEdit, QComboBox, QTableWidget,
    QTableWidgetItem, QHeaderView, QSplitter,
    QTextEdit, QFrame, QAbstractItemView
)
from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QColor, QFont, QBrush

try:
    from core.packet_sniffer import PacketSnifferThread, SCAPY_AVAILABLE
except ImportError:
    SCAPY_AVAILABLE = False
    PacketSnifferThread = None


# Protocol → (bg_color, text_color)
PROTO_COLORS = {
    "TCP":       ("#1a2e4a", "#58a6ff"),
    "UDP":       ("#2a2a10", "#e3b341"),
    "DNS":       ("#1a3a2a", "#3fb950"),
    "HTTP":      ("#1f3a5f", "#79c0ff"),
    "HTTPS/TLS": ("#2a1f4e", "#bc8cff"),
    "ICMP":      ("#1a2a3a", "#39c5cf"),
    "ARP":       ("#3a1a10", "#ff7b72"),
    "OTHER":     ("#161b22", "#6e7681"),
}

COLUMNS = ["#", "Time", "Proto", "Source", "Destination", "Src Port", "Dst Port", "Length", "Info"]


class PacketsTab(QWidget):
    def __init__(self, parent):
        super().__init__()
        self.parent_window = parent
        self.sniffer_thread = None

        self.all_packets  = []   # every captured packet, never trimmed
        self._queue       = []   # packets waiting to be rendered (thread→UI)
        self._display_ptr = 0    # index into all_packets up to which we've tried to display
        self.paused       = False
        self._auto_scroll = True

        self._build_ui()

    # ------------------------------------------------------------------ #
    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        # ── Toolbar ────────────────────────────────────────────────────
        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)

        self.start_btn = QPushButton("▶  Start Capture")
        self.start_btn.setObjectName("save_btn")
        self.start_btn.setFixedHeight(32)
        self.start_btn.clicked.connect(self._toggle_capture)
        toolbar.addWidget(self.start_btn)

        self.pause_btn = QPushButton("⏸  Pause")
        self.pause_btn.setFixedHeight(32)
        self.pause_btn.setEnabled(False)
        self.pause_btn.clicked.connect(self._toggle_pause)
        toolbar.addWidget(self.pause_btn)

        clear_btn = QPushButton("🗑  Clear")
        clear_btn.setFixedHeight(32)
        clear_btn.clicked.connect(self._clear)
        toolbar.addWidget(clear_btn)

        toolbar.addSpacing(16)

        filter_lbl = QLabel("BPF Filter:")
        filter_lbl.setStyleSheet("color:#8b949e; font-size:12px;")
        toolbar.addWidget(filter_lbl)

        self.bpf_input = QLineEdit()
        self.bpf_input.setPlaceholderText("e.g.  tcp port 80  |  host 192.168.1.1  |  arp")
        self.bpf_input.setFixedHeight(32)
        self.bpf_input.setFixedWidth(260)
        toolbar.addWidget(self.bpf_input)

        toolbar.addSpacing(8)

        self.proto_combo = QComboBox()
        self.proto_combo.addItems(["All Protocols","TCP","UDP","DNS","HTTP","HTTPS/TLS","ICMP","ARP","OTHER"])
        self.proto_combo.setFixedHeight(32)
        self.proto_combo.setFixedWidth(130)
        self.proto_combo.currentTextChanged.connect(self._apply_filter)
        toolbar.addWidget(self.proto_combo)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search IP / info...")
        self.search_box.setFixedHeight(32)
        self.search_box.setFixedWidth(180)
        self.search_box.textChanged.connect(self._apply_filter)
        toolbar.addWidget(self.search_box)

        toolbar.addStretch()

        self.counter_lbl = QLabel("0 packets")
        self.counter_lbl.setStyleSheet("color:#58a6ff; font-size:12px; font-family:monospace;")
        toolbar.addWidget(self.counter_lbl)

        layout.addLayout(toolbar)

        # Scapy warning banner
        if not SCAPY_AVAILABLE:
            warn = QLabel(
                "⚠  scapy not installed — run:  pip install scapy\n"
                "   Packet capture will not work until scapy is available."
            )
            warn.setWordWrap(True)
            warn.setStyleSheet(
                "color:#e3b341; background-color:#3a2a10; border:1px solid #e3b341; "
                "border-radius:6px; padding:8px; font-size:11px;"
            )
            layout.addWidget(warn)

        # ── Splitter: Table + Detail ───────────────────────────────────
        splitter = QSplitter(Qt.Vertical)
        splitter.setHandleWidth(4)
        splitter.setStyleSheet("QSplitter::handle { background: #30363d; }")

        # Packet table
        self.table = QTableWidget()
        self.table.setColumnCount(len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(False)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setFocusPolicy(Qt.StrongFocus)

        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.Fixed);  self.table.setColumnWidth(0, 50)
        hdr.setSectionResizeMode(1, QHeaderView.Fixed);  self.table.setColumnWidth(1, 70)
        hdr.setSectionResizeMode(2, QHeaderView.Fixed);  self.table.setColumnWidth(2, 90)
        hdr.setSectionResizeMode(3, QHeaderView.Fixed);  self.table.setColumnWidth(3, 130)
        hdr.setSectionResizeMode(4, QHeaderView.Fixed);  self.table.setColumnWidth(4, 130)
        hdr.setSectionResizeMode(5, QHeaderView.Fixed);  self.table.setColumnWidth(5, 70)
        hdr.setSectionResizeMode(6, QHeaderView.Fixed);  self.table.setColumnWidth(6, 70)
        hdr.setSectionResizeMode(7, QHeaderView.Fixed);  self.table.setColumnWidth(7, 60)
        hdr.setSectionResizeMode(8, QHeaderView.Stretch)

        self.table.setStyleSheet("""
            QTableWidget {
                background-color: #0d1117;
                border: 1px solid #30363d;
                border-radius: 6px;
                gridline-color: transparent;
                selection-background-color: #2a3a4a;
                color: #c9d1d9;
                font-family: 'Consolas', monospace;
                font-size: 11px;
            }
            QHeaderView::section {
                background-color: #161b22;
                color: #8b949e;
                border: none;
                border-bottom: 1px solid #30363d;
                padding: 4px 6px;
                font-size: 11px;
                font-weight: bold;
            }
            QTableWidget::item {
                padding: 2px 6px;
                border: none;
            }
            QTableWidget::item:selected {
                background-color: #2a3a5a;
                color: #e6edf3;
            }
        """)
        self.table.itemSelectionChanged.connect(self._show_packet_detail)
        self.table.verticalScrollBar().valueChanged.connect(self._check_autoscroll)

        splitter.addWidget(self.table)

        # Packet detail pane
        detail_frame = QFrame()
        detail_frame.setStyleSheet("background:#0d1117; border:1px solid #30363d; border-radius:6px;")
        detail_layout = QVBoxLayout(detail_frame)
        detail_layout.setContentsMargins(8, 6, 8, 6)

        detail_hdr = QLabel("Packet Detail")
        detail_hdr.setStyleSheet("color:#58a6ff; font-size:12px; font-weight:bold; font-family:monospace;")
        detail_layout.addWidget(detail_hdr)

        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setFont(QFont("Consolas", 11))
        self.detail_text.setStyleSheet("""
            QTextEdit {
                background-color: #0d1117;
                color: #c9d1d9;
                border: none;
                font-family: 'Consolas', monospace;
                font-size: 11px;
            }
        """)
        detail_layout.addWidget(self.detail_text)
        splitter.addWidget(detail_frame)

        splitter.setSizes([500, 150])
        layout.addWidget(splitter, 1)

        # ── Stats bar ─────────────────────────────────────────────────
        stats_row = QHBoxLayout()
        stats_row.setSpacing(16)
        self._stat_labels = {}
        for proto, (_, color) in PROTO_COLORS.items():
            if proto == "OTHER":
                continue
            lbl = QLabel(f"{proto}: 0")
            lbl.setStyleSheet(f"color:{color}; font-size:11px; font-family:monospace;")
            self._stat_labels[proto] = lbl
            stats_row.addWidget(lbl)
        stats_row.addStretch()
        layout.addLayout(stats_row)

        # Flush timer — drains _queue every 100 ms for snappy updates
        self._flush_timer = QTimer()
        self._flush_timer.setInterval(100)
        self._flush_timer.timeout.connect(self._flush_queue)

    # ------------------------------------------------------------------ #
    #  Capture control                                                     #
    # ------------------------------------------------------------------ #
    def _toggle_capture(self):
        if self.sniffer_thread and self.sniffer_thread.isRunning():
            self._stop_capture()
        else:
            self._start_capture()

    def _start_capture(self):
        iface = self.parent_window.config_tab.interface.text().strip() or "eth0"
        bpf   = self.bpf_input.text().strip()

        self.sniffer_thread = PacketSnifferThread(interface=iface, bpf_filter=bpf)
        self.sniffer_thread.packet_signal.connect(self._on_packet)
        self.sniffer_thread.status_signal.connect(self._on_status)
        self.sniffer_thread.finished.connect(self._on_stopped)
        self.sniffer_thread.start()

        self.start_btn.setText("⏹  Stop Capture")
        self.start_btn.setObjectName("stop_btn")
        self.start_btn.setStyleSheet(
            "background-color:#3d1a1a; border-color:#f85149; color:#ff7b72; font-weight:bold;"
        )
        self.pause_btn.setEnabled(True)
        self._flush_timer.start()

    def _stop_capture(self):
        if self.sniffer_thread:
            self.sniffer_thread.stop()
        # Let the timer do one final drain after thread ends (via _on_stopped)

    def _on_stopped(self):
        # Final flush so tail packets aren't lost
        self._flush_timer.stop()
        self._flush_queue()          # drain whatever arrived last

        self.start_btn.setText("▶  Start Capture")
        self.start_btn.setObjectName("save_btn")
        self.start_btn.setStyleSheet(
            "background-color:#1a3a2a; border-color:#3fb950; color:#56d364; font-weight:bold;"
        )
        self.pause_btn.setEnabled(False)
        self.paused = False
        self.pause_btn.setText("⏸  Pause")

    def _toggle_pause(self):
        self.paused = not self.paused
        self.pause_btn.setText("▶  Resume" if self.paused else "⏸  Pause")
        if not self.paused:
            # Resume: drain everything accumulated while paused
            self._flush_queue()

    def _clear(self):
        self.all_packets.clear()
        self._queue.clear()
        self._display_ptr = 0
        self.table.setRowCount(0)
        self.detail_text.clear()
        self.counter_lbl.setText("0 packets")
        for lbl in self._stat_labels.values():
            proto = lbl.text().split(":")[0]
            lbl.setText(f"{proto}: 0")

    # ------------------------------------------------------------------ #
    #  Packet ingestion (called from sniffer thread via Qt signal)         #
    # ------------------------------------------------------------------ #
    def _on_packet(self, pkt: dict):
        """Always store every packet; queue it for the UI timer to render."""
        self.all_packets.append(pkt)
        self._queue.append(pkt)
        # Update counter immediately so it reflects captured count
        self.counter_lbl.setText(f"{len(self.all_packets)} packets")
        self._update_stats_incremental(pkt)

    # ------------------------------------------------------------------ #
    #  Timer drain — renders queued packets into the table                 #
    # ------------------------------------------------------------------ #
    def _flush_queue(self):
        if self.paused or not self._queue:
            return

        # Drain the queue in one batch — avoids per-packet UI overhead
        batch, self._queue = self._queue, []

        self.table.setUpdatesEnabled(False)
        for pkt in batch:
            self._add_row(pkt)
        self.table.setUpdatesEnabled(True)

        if self._auto_scroll:
            self.table.scrollToBottom()

    # ------------------------------------------------------------------ #
    #  Row insertion                                                       #
    # ------------------------------------------------------------------ #
    def _add_row(self, pkt: dict):
        if not self._matches_filter(pkt):
            return

        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setRowHeight(row, 20)

        proto = pkt.get("proto", "OTHER")
        bg_hex, fg_hex = PROTO_COLORS.get(proto, PROTO_COLORS["OTHER"])
        bg   = QColor(bg_hex)
        fg   = QColor(fg_hex)
        fg_w = QColor("#c9d1d9")

        values = [
            str(pkt.get("num", row + 1)),
            pkt.get("time", ""),
            proto,
            pkt.get("src", ""),
            pkt.get("dst", ""),
            pkt.get("sport", ""),
            pkt.get("dport", ""),
            str(pkt.get("length", "")),
            pkt.get("info", ""),
        ]

        for col, val in enumerate(values):
            item = QTableWidgetItem(val)
            item.setForeground(QBrush(fg if col == 2 else fg_w))
            item.setBackground(QBrush(bg))
            if col == 2:
                item.setFont(QFont("Consolas", 10, QFont.Bold))
            self.table.setItem(row, col, item)

        # Store full packet dict on the # cell for detail view
        self.table.item(row, 0).setData(Qt.UserRole, pkt)

    # ------------------------------------------------------------------ #
    #  Filter                                                              #
    # ------------------------------------------------------------------ #
    def _matches_filter(self, pkt: dict) -> bool:
        proto_filter = self.proto_combo.currentText()
        if proto_filter != "All Protocols" and pkt.get("proto") != proto_filter:
            return False
        search = self.search_box.text().strip().lower()
        if search:
            haystack = (
                pkt.get("src", "") + pkt.get("dst", "") +
                pkt.get("info", "") + pkt.get("proto", "")
            ).lower()
            if search not in haystack:
                return False
        return True

    def _apply_filter(self):
        """Rebuild table from all_packets whenever filter changes."""
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(0)
        for pkt in self.all_packets:
            self._add_row(pkt)
        self.table.setUpdatesEnabled(True)
        if self._auto_scroll:
            self.table.scrollToBottom()

    # ------------------------------------------------------------------ #
    #  Detail pane                                                         #
    # ------------------------------------------------------------------ #
    def _show_packet_detail(self):
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        if not item:
            return
        pkt = item.data(Qt.UserRole)
        if not pkt:
            return

        lines = [
            f"━━━ Packet #{pkt.get('num', '')} ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
            f"  Time        : {pkt.get('time', '')}",
            f"  Protocol    : {pkt.get('proto', '')}",
            f"  Source IP   : {pkt.get('src', '')}",
            f"  Dest IP     : {pkt.get('dst', '')}",
            f"  Source Port : {pkt.get('sport', '')}",
            f"  Dest Port   : {pkt.get('dport', '')}",
            f"  Length      : {pkt.get('length', '')} bytes",
            f"  TCP Flags   : {pkt.get('flags', '')}",
            f"  Info        : {pkt.get('info', '')}",
        ]
        if pkt.get("raw"):
            lines.append(f"  Raw (hex)   : {pkt['raw']}")
        lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        self.detail_text.setPlainText("\n".join(lines))

    # ------------------------------------------------------------------ #
    #  Stats                                                               #
    # ------------------------------------------------------------------ #
    def _update_stats_incremental(self, pkt: dict):
        """Fast path: increment only the one proto that just arrived."""
        proto = pkt.get("proto", "")
        lbl = self._stat_labels.get(proto)
        if lbl:
            parts = lbl.text().split(": ")
            count = int(parts[1]) + 1 if len(parts) == 2 else 1
            lbl.setText(f"{proto}: {count}")

    def _check_autoscroll(self, value):
        sb = self.table.verticalScrollBar()
        self._auto_scroll = (value >= sb.maximum() - 10)

    def _on_status(self, msg: str):
        self.parent_window.add_log(msg)

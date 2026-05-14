from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLineEdit,
    QComboBox, QPushButton, QScrollArea, QFrame, QLabel
)
from PyQt5.QtCore import Qt, QTimer
from core.log_parser import parse_log_line


# ===================== SINGLE LOG ENTRY WIDGET =====================
class LogEntryWidget(QWidget):
    LEVEL_COLORS = {
        'info':    ('#1f3a5f', '#58a6ff', '#79c0ff'),
        'warning': ('#3a2a10', '#e3b341', '#f0c04d'),
        'error':   ('#3d1a1a', '#f85149', '#ff7b72'),
        'event':   ('#1a2e3a', '#39c5cf', '#6ed4db'),
        'start':   ('#1a3a2a', '#3fb950', '#56d364'),
        'success': ('#1a3a2a', '#3fb950', '#56d364'),
        'stop':    ('#3d1a1a', '#f85149', '#ff7b72'),
        'system':  ('#21262d', '#8b949e', '#c9d1d9'),
        'raw':     ('#161b22', '#30363d', '#8b949e'),
    }

    MODULE_ICONS = {
        'arp.spoof':         '⚡',
        'dns.spoof':         '🔀',
        'net.probe':         '🔍',
        'sys.log':           '⚙',
        'zerogod':           '📡',
        'endpoint.new':      '🖥',
        'zeroconf.service':  '🔗',
        'zeroconf.browsing': '🔗',
        'system':            '●',
    }

    def __init__(self, entry, parent=None):
        super().__init__(parent)
        level = entry.get('level', 'raw')
        bg, border, text_color = self.LEVEL_COLORS.get(level, self.LEVEL_COLORS['raw'])

        container = QWidget()
        container.setStyleSheet(f"""
            background-color: {bg};
            border-left: 3px solid {border};
            border-radius: 4px;
        """)

        row = QHBoxLayout(container)
        row.setContentsMargins(10, 6, 10, 6)
        row.setSpacing(8)

        if entry.get('time'):
            time_lbl = QLabel(entry['time'])
            time_lbl.setStyleSheet(
                "color: #6e7681; font-size: 11px; font-family: monospace; min-width: 60px;"
            )
            time_lbl.setFixedWidth(60)
            row.addWidget(time_lbl)

        module = entry.get('module', '')
        icon   = self.MODULE_ICONS.get(module, '·')
        if module and module not in ('system', 'raw', ''):
            mod_lbl = QLabel(f"{icon} {module}")
            mod_lbl.setStyleSheet(f"""
                background-color: rgba(255,255,255,0.05);
                color: {border};
                font-size: 11px;
                font-family: monospace;
                padding: 2px 6px;
                border-radius: 3px;
                min-width: 80px;
                max-width: 160px;
            """)
            row.addWidget(mod_lbl)

        msg_lbl = QLabel(entry.get('message', ''))
        msg_lbl.setStyleSheet(
            f"color: {text_color}; font-size: 12px; font-family: 'Consolas', monospace;"
        )
        msg_lbl.setWordWrap(True)
        row.addWidget(msg_lbl, 1)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 1, 0, 1)
        outer.addWidget(container)


# ===================== LOGS TAB =====================
class LogsTab(QWidget):
    FILTER_LEVELS = ['All', 'Info', 'Warning', 'Error', 'Event', 'System']

    def __init__(self):
        super().__init__()
        self.all_entries   = []
        self.active_filter = 'All'
        self.search_text   = ''

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        # --- Toolbar ---
        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search logs...")
        self.search_box.textChanged.connect(self._on_search)
        toolbar.addWidget(self.search_box, 1)

        self.filter_combo = QComboBox()
        self.filter_combo.addItems(self.FILTER_LEVELS)
        self.filter_combo.currentTextChanged.connect(self._on_filter_change)
        self.filter_combo.setFixedWidth(110)
        toolbar.addWidget(self.filter_combo)

        clear_btn = QPushButton("Clear")
        clear_btn.setFixedWidth(70)
        clear_btn.clicked.connect(self.clear_logs)
        toolbar.addWidget(clear_btn)

        layout.addLayout(toolbar)

        # --- Stats bar ---
        stats_row = QHBoxLayout()
        stats_row.setSpacing(12)
        self.stats = {}
        for level, color in [
            ('Info', '#58a6ff'), ('Warning', '#e3b341'),
            ('Error', '#f85149'), ('Event', '#39c5cf')
        ]:
            lbl = QLabel(f"{level}: 0")
            lbl.setStyleSheet(f"color: {color}; font-size: 11px; font-family: monospace;")
            self.stats[level.lower()] = lbl
            stats_row.addWidget(lbl)
        stats_row.addStretch()
        layout.addLayout(stats_row)

        # --- Scroll area ---
        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.NoFrame)
        self.scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.scroll_area.setStyleSheet("background: transparent;")

        self.log_container = QWidget()
        self.log_container.setStyleSheet("background: #0d1117;")
        self.log_layout = QVBoxLayout(self.log_container)
        self.log_layout.setContentsMargins(0, 0, 0, 0)
        self.log_layout.setSpacing(2)
        self.log_layout.addStretch()

        self.scroll_area.setWidget(self.log_container)
        layout.addWidget(self.scroll_area)

    # --- Internal helpers ---
    def _on_search(self, text):
        self.search_text = text.lower()
        self._rebuild_display()

    def _on_filter_change(self, text):
        self.active_filter = text
        self._rebuild_display()

    def _rebuild_display(self):
        while self.log_layout.count() > 1:
            item = self.log_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        filter_lower = self.active_filter.lower()
        for entry in self.all_entries:
            if filter_lower != 'all' and entry.get('level', '') != filter_lower:
                continue
            search_target = (entry.get('message', '') + entry.get('module', '')).lower()
            if self.search_text and self.search_text not in search_target:
                continue
            self.log_layout.insertWidget(self.log_layout.count() - 1, LogEntryWidget(entry))

    def _update_stats(self):
        counts = {'info': 0, 'warning': 0, 'error': 0, 'event': 0}
        for entry in self.all_entries:
            lvl = entry.get('level', '')
            if lvl in counts:
                counts[lvl] += 1
        for level, lbl in self.stats.items():
            lbl.setText(f"{level.title()}: {counts.get(level, 0)}")

    def _passes_filter(self, entry):
        filter_lower = self.active_filter.lower()
        if filter_lower != 'all' and entry.get('level', '') != filter_lower:
            return False
        search_target = (entry.get('message', '') + entry.get('module', '')).lower()
        if self.search_text and self.search_text not in search_target:
            return False
        return True

    # --- Public API ---
    def append_log(self, raw_text):
        entry = parse_log_line(raw_text)
        if not entry:
            return
        self.all_entries.append(entry)
        self._update_stats()

        if not self._passes_filter(entry):
            return

        self.log_layout.insertWidget(self.log_layout.count() - 1, LogEntryWidget(entry))
        QTimer.singleShot(
            10,
            lambda: self.scroll_area.verticalScrollBar().setValue(
                self.scroll_area.verticalScrollBar().maximum()
            )
        )

    def clear_logs(self):
        self.all_entries.clear()
        self._rebuild_display()
        for lbl in self.stats.values():
            prefix = lbl.text().split(':')[0]
            lbl.setText(f"{prefix}: 0")

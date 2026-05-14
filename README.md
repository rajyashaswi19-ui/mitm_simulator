# ⚔ MITM Simulator

A PyQt5-based Man-in-the-Middle attack simulator with a live Wireshark-style packet sniffer.

---

## 📁 Project Structure

```
MITM_Simulator/
│
├── main.py                  # Entry point
├── config.json              # Saved network config (auto-generated)
├── requirements.txt         # Python dependencies
│
├── core/                    # Backend logic
│   ├── __init__.py
│   ├── logger.py            # File logger setup
│   ├── log_parser.py        # Parses bettercap / sniffer log lines
│   ├── packet_sniffer.py    # Live scapy packet capture thread (NEW)
│   ├── runner.py            # Subprocess runner helpers
│   └── validator.py         # IP / input validators
│
├── gui/                     # PyQt5 UI
│   ├── __init__.py
│   ├── main_window.py       # Main window + tab host
│   ├── style.py             # Dark theme stylesheet
│   ├── config_tab.py        # ⚙ Network & DNS config form
│   ├── attacks_tab.py       # ⚡ ARP / DNS spoof launchers
│   ├── attack_thread.py     # bettercap wrapper thread
│   ├── packets_tab.py       # 🦈 Live packet sniffer UI (NEW)
│   └── logs_tab.py          # 📋 Structured log viewer
│
└── logs/                    # Runtime log output
    └── app.log              # Auto-created on first run
```

---

## ⚙ Requirements

- Python 3.8+
- bettercap (`sudo apt install bettercap`)
- pip packages:

```bash
pip install -r requirements.txt
```

---

## 🚀 Running

> Must run as root for raw packet capture and ARP spoofing.

```bash
sudo python3 main.py
```

---

## 🦈 Packets Tab Features

| Feature | Details |
|---|---|
| Live capture | Uses scapy on selected interface |
| Protocol colors | TCP, UDP, DNS, HTTP, HTTPS, ARP, ICMP |
| BPF filter | e.g. `tcp port 80`, `host 192.168.1.1`, `arp` |
| Protocol dropdown | Filter by single protocol |
| Search | Filter by IP or info text |
| Detail pane | Click row to inspect full packet |
| Pause / Resume | Buffer packets while paused |
| Stats bar | Per-protocol counters |

---

## ⚠ Legal Notice

This tool is for **educational and authorized penetration testing only**.  
Do not use on networks you do not own or have explicit permission to test.

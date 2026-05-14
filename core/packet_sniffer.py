"""
core/packet_sniffer.py
Live packet capture thread using scapy.
Emits parsed packet dicts via Qt signal.
"""

import time
from PyQt5.QtCore import QThread, pyqtSignal

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, ARP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class PacketSnifferThread(QThread):
    """Captures live packets on the given interface and emits packet_signal."""

    packet_signal  = pyqtSignal(dict)   # emits parsed packet info
    status_signal  = pyqtSignal(str)    # emits status / error messages

    def __init__(self, interface="eth0", bpf_filter="", parent=None):
        super().__init__(parent)
        self.interface  = interface
        self.bpf_filter = bpf_filter
        self._running   = False
        self._count     = 0

    # ------------------------------------------------------------------ #
    def run(self):
        if not SCAPY_AVAILABLE:
            self.status_signal.emit(
                "[sniffer] [err] scapy not installed — run: pip install scapy"
            )
            return

        self._running = True
        self._count   = 0
        self.status_signal.emit(
            f"[sniffer] [inf] Starting capture on {self.interface} "
            f"filter='{self.bpf_filter or 'none'}'"
        )

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter or None,
                prn=self._handle_packet,
                store=False,
                stop_filter=lambda _: not self._running,
            )
        except PermissionError:
            self.status_signal.emit(
                "[sniffer] [err] Permission denied — run as root or add CAP_NET_RAW"
            )
        except OSError as e:
            self.status_signal.emit(f"[sniffer] [err] Interface error: {e}")
        except Exception as e:
            self.status_signal.emit(f"[sniffer] [err] {e}")
        finally:
            self.status_signal.emit(
                f"[sniffer] [inf] Capture stopped — {self._count} packets captured"
            )

    # ------------------------------------------------------------------ #
    def _handle_packet(self, pkt):
        if not self._running:
            return
        self._count += 1
        parsed = self._parse(pkt)
        self.packet_signal.emit(parsed)

    # ------------------------------------------------------------------ #
    def _parse(self, pkt):
        info = {
            "num":      self._count,
            "time":     time.strftime("%H:%M:%S"),
            "proto":    "OTHER",
            "src":      "",
            "dst":      "",
            "sport":    "",
            "dport":    "",
            "length":   len(pkt),
            "flags":    "",
            "info":     "",
            "raw":      "",
        }

        # ARP
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            info["proto"] = "ARP"
            info["src"]   = arp.psrc
            info["dst"]   = arp.pdst
            op = "Request" if arp.op == 1 else "Reply"
            info["info"]  = f"ARP {op} — who has {arp.pdst}? Tell {arp.psrc}"
            return info

        # IP layer
        if pkt.haslayer(IP):
            ip = pkt[IP]
            info["src"]    = ip.src
            info["dst"]    = ip.dst
            info["length"] = ip.len

            # DNS (UDP 53)
            if pkt.haslayer(DNS):
                dns = pkt[DNS]
                info["proto"] = "DNS"
                info["sport"] = str(pkt[UDP].sport) if pkt.haslayer(UDP) else ""
                info["dport"] = str(pkt[UDP].dport) if pkt.haslayer(UDP) else ""
                qname = ""
                if dns.qd:
                    try:
                        qname = dns.qd.qname.decode(errors="replace").rstrip(".")
                    except Exception:
                        qname = str(dns.qd.qname)
                qr = "Response" if dns.qr else "Query"
                info["info"] = f"DNS {qr}: {qname}" if qname else f"DNS {qr}"
                return info

            # TCP
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                info["proto"] = "TCP"
                info["sport"] = str(tcp.sport)
                info["dport"] = str(tcp.dport)
                flags_map = {0x01:"FIN",0x02:"SYN",0x04:"RST",0x08:"PSH",
                             0x10:"ACK",0x20:"URG",0x40:"ECE",0x80:"CWR"}
                active = [v for k,v in flags_map.items() if tcp.flags & k]
                info["flags"] = " ".join(active)

                # Detect HTTP
                if tcp.dport in (80, 8080) or tcp.sport in (80, 8080):
                    info["proto"] = "HTTP"
                    if pkt.haslayer(Raw):
                        raw_data = pkt[Raw].load
                        try:
                            text = raw_data.decode(errors="replace")
                            first_line = text.split("\r\n")[0][:120]
                            info["info"] = first_line
                        except Exception:
                            pass
                elif tcp.dport == 443 or tcp.sport == 443:
                    info["proto"] = "HTTPS/TLS"
                    info["info"]  = "Encrypted TLS"
                else:
                    info["info"] = f"{' '.join(active)} Seq={tcp.seq}"

                if pkt.haslayer(Raw) and not info["info"]:
                    try:
                        info["raw"] = pkt[Raw].load[:60].hex()
                    except Exception:
                        pass
                return info

            # UDP
            if pkt.haslayer(UDP):
                udp = pkt[UDP]
                info["proto"] = "UDP"
                info["sport"] = str(udp.sport)
                info["dport"] = str(udp.dport)
                info["info"]  = f"UDP {udp.sport} → {udp.dport} len={udp.len}"
                return info

            # ICMP
            if pkt.haslayer(ICMP):
                icmp = pkt[ICMP]
                info["proto"] = "ICMP"
                type_names = {0:"Echo Reply",8:"Echo Request",3:"Unreachable",
                              11:"Time Exceeded"}
                info["info"] = type_names.get(icmp.type, f"Type {icmp.type}")
                return info

        return info

    # ------------------------------------------------------------------ #
    def stop(self):
        self._running = False

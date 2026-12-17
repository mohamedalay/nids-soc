"""Capture réseau LIVE (optionnelle) avec Scapy : agrège les paquets en flux, sans lire les charges utiles.

Prérequis Windows : installer Npcap (https://npcap.com) et lancer le terminal en administrateur.
N'utiliser que sur un réseau pour lequel vous avez l'autorisation explicite de surveiller le trafic.
"""
import logging
import threading
import time

log = logging.getLogger("nids.capture")


def list_interfaces():
    try:
        from scapy.all import get_if_list
        return list(get_if_list())
    except Exception as exc:  # scapy absent ou driver manquant
        log.warning("Impossible de lister les interfaces : %s", exc)
        return []


class FlowTable:
    """Regroupe les paquets en flux bidirectionnels (clé = 5-uplet normalisé)."""

    def __init__(self, idle=5.0, max_age=30.0):
        self.flows, self.idle, self.max_age = {}, idle, max_age

    def add_packet(self, pkt, ts=None):
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        if IP not in pkt:
            return
        ip, ts = pkt[IP], ts if ts is not None else float(pkt.time)
        size = len(pkt)
        if TCP in pkt:
            proto, sp, dp, flags = "tcp", pkt[TCP].sport, pkt[TCP].dport, int(pkt[TCP].flags)
        elif UDP in pkt:
            proto, sp, dp, flags = "udp", pkt[UDP].sport, pkt[UDP].dport, 0
        elif ICMP in pkt:
            proto, sp, dp, flags = "icmp", 0, 0, 0
        else:
            return
        key, rkey = (ip.src, ip.dst, sp, dp, proto), (ip.dst, ip.src, dp, sp, proto)
        if rkey in self.flows:
            f, fwd = self.flows[rkey], False
        else:
            f = self.flows.setdefault(key, {"ts": ts, "last": ts, "src_ip": ip.src, "dst_ip": ip.dst,
                                            "src_port": sp, "dst_port": dp, "proto": proto,
                                            "fwd_packets": 0, "bwd_packets": 0, "fwd_bytes": 0,
                                            "bwd_bytes": 0, "syn_count": 0, "rst_count": 0})
            fwd = True
        f["fwd_packets" if fwd else "bwd_packets"] += 1
        f["fwd_bytes" if fwd else "bwd_bytes"] += size
        f["last"] = ts
        if proto == "tcp":
            f["syn_count"] += int(bool(flags & 0x02) and not flags & 0x10)
            f["rst_count"] += int(bool(flags & 0x04))

    def flush(self, now=None, force=False):
        now, done = now or time.time(), []
        for key, f in list(self.flows.items()):
            if force or now - f["last"] > self.idle or now - f["ts"] > self.max_age:
                f["duration"] = max(f["last"] - f["ts"], 0.0)
                done.append(f)
                del self.flows[key]
        return done


class LiveCapture:
    """Thread de sniffing + callback périodique avec les flux terminés."""

    def __init__(self, interface, bpf, on_flows, flush_every=3.0):
        self.interface, self.bpf, self.on_flows, self.flush_every = interface, bpf, on_flows, flush_every
        self.table, self._stop, self.error, self.packets = FlowTable(), threading.Event(), None, 0
        self._threads = []

    def start(self):
        from scapy.all import AsyncSniffer
        self._sniffer = AsyncSniffer(iface=self.interface or None, filter=self.bpf or None, store=False,
                                     prn=self._on_packet)
        self._sniffer.start()
        t = threading.Thread(target=self._flusher, daemon=True, name="nids-flusher")
        t.start(); self._threads.append(t)

    def _on_packet(self, pkt):
        try:
            self.table.add_packet(pkt); self.packets += 1
        except Exception:  # un paquet mal formé ne doit jamais arrêter la capture
            log.exception("paquet ignoré")

    def _flusher(self):
        while not self._stop.wait(self.flush_every):
            try:
                done = self.table.flush()
                if done:
                    self.on_flows(done)
            except Exception as exc:
                self.error = str(exc); log.exception("erreur de flush")

    def stop(self):
        self._stop.set()
        try:
            self._sniffer.stop()
        except Exception:
            pass
        done = self.table.flush(force=True)
        if done:
            self.on_flows(done)

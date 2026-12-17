"""Extraction des caractéristiques réseau à partir de métadonnées de flux.

Aucune charge utile (payload) n'est utilisée : le système fonctionne donc aussi
sur du trafic chiffré (TLS) à partir des seules métadonnées (tailles, durées, ports, drapeaux TCP).
"""
import ipaddress
from collections import Counter, defaultdict, deque

import numpy as np
import pandas as pd

CLASSES = ["normal", "portscan", "dos", "suspicious"]
PROTOS = {"tcp": 0, "udp": 1, "icmp": 2}
TLS_PORTS = {443, 465, 563, 636, 853, 993, 995, 8443}

RAW_FIELDS = ["ts", "src_ip", "dst_ip", "src_port", "dst_port", "proto", "duration",
              "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes", "syn_count", "rst_count"]
FEATURES = ["duration", "proto_code", "dst_port", "fwd_packets", "bwd_packets", "fwd_bytes",
            "bwd_bytes", "syn_count", "rst_count", "pkt_size_mean", "pkt_rate", "byte_rate",
            "bwd_ratio", "tls", "src_conn_count", "src_distinct_ports", "dst_conn_count"]
FEATURE_HELP = {
    "duration": "Durée du flux (s)", "proto_code": "Protocole (0 TCP, 1 UDP, 2 ICMP)",
    "dst_port": "Port destination", "fwd_packets": "Paquets client→serveur",
    "bwd_packets": "Paquets serveur→client", "fwd_bytes": "Octets client→serveur",
    "bwd_bytes": "Octets serveur→client", "syn_count": "Paquets SYN", "rst_count": "Paquets RST",
    "pkt_size_mean": "Taille moyenne des paquets", "pkt_rate": "Paquets par seconde",
    "byte_rate": "Octets par seconde", "bwd_ratio": "Part des paquets de retour",
    "tls": "Port chiffré (TLS) déduit du port", "src_conn_count": "Connexions de la source (fenêtre)",
    "src_distinct_ports": "Ports distincts visés par la source (fenêtre)",
    "dst_conn_count": "Connexions reçues par la cible (fenêtre)",
}


class ValidationError(ValueError):
    pass


def validate_flow(raw):
    """Valide et normalise un flux entrant (API, CSV). Lève ValidationError si invalide."""
    if not isinstance(raw, dict):
        raise ValidationError("Le flux doit être un objet JSON")
    out = {}
    for ip_field in ("src_ip", "dst_ip"):
        try:
            out[ip_field] = str(ipaddress.ip_address(str(raw.get(ip_field, "")).strip()))
        except ValueError:
            raise ValidationError(f"{ip_field} invalide : {raw.get(ip_field)!r}")
    proto = str(raw.get("proto", "")).strip().lower()
    if proto not in PROTOS:
        raise ValidationError(f"proto invalide : {raw.get('proto')!r} (tcp, udp ou icmp)")
    out["proto"] = proto
    try:
        for f in ("src_port", "dst_port"):
            v = int(float(raw.get(f, 0) or 0))
            if not 0 <= v <= 65535:
                raise ValidationError(f"{f} hors plage 0-65535")
            out[f] = v
        for f in ("fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes", "syn_count", "rst_count"):
            v = int(float(raw.get(f, 0) or 0))
            if v < 0:
                raise ValidationError(f"{f} ne peut pas être négatif")
            out[f] = v
        out["duration"] = float(raw.get("duration", 0) or 0)
        out["ts"] = float(raw["ts"]) if raw.get("ts") not in (None, "") else None
    except (TypeError, ValueError) as exc:
        if isinstance(exc, ValidationError):
            raise
        raise ValidationError(f"valeur numérique invalide : {exc}")
    if out["duration"] < 0:
        raise ValidationError("duration ne peut pas être négative")
    if out["fwd_packets"] + out["bwd_packets"] == 0:
        raise ValidationError("le flux doit contenir au moins un paquet")
    return out


class WindowAggregator:
    """Fenêtre glissante (en secondes) qui calcule des statistiques par source et par cible.

    - src_conn_count : nombre de connexions ouvertes par la source dans la fenêtre
    - src_distinct_ports : nombre de ports de destination distincts visés par la source
    - dst_conn_count : nombre de connexions reçues par la cible
    Ces trois indicateurs permettent de repérer scans de ports, brute force et DoS.
    """

    def __init__(self, window=10.0):
        self.window = float(window)
        self.src = defaultdict(deque)
        self.src_ports = defaultdict(Counter)
        self.dst = defaultdict(deque)

    def _expire(self, now):
        limit = now - self.window
        for key, dq in list(self.src.items()):
            while dq and dq[0][0] < limit:
                _, port = dq.popleft()
                self.src_ports[key][port] -= 1
                if self.src_ports[key][port] <= 0:
                    del self.src_ports[key][port]
            if not dq:
                del self.src[key]
                self.src_ports.pop(key, None)
        for key, dq in list(self.dst.items()):
            while dq and dq[0] < limit:
                dq.popleft()
            if not dq:
                del self.dst[key]

    def process(self, flows):
        """flows : liste de dicts triés ou non ; ajoute les 3 compteurs dans chaque dict."""
        flows.sort(key=lambda f: f["ts"])
        last_expire = None
        for f in flows:
            if last_expire is None or f["ts"] - last_expire > 1.0:
                self._expire(f["ts"])
                last_expire = f["ts"]
            s, d, p = f["src_ip"], f["dst_ip"], f["dst_port"]
            self.src[s].append((f["ts"], p))
            self.src_ports[s][p] += 1
            self.dst[d].append(f["ts"])
            f["src_conn_count"] = len(self.src[s])
            f["src_distinct_ports"] = len(self.src_ports[s])
            f["dst_conn_count"] = len(self.dst[d])
        return flows


def to_frame(flows):
    """Liste de dicts (avec compteurs de fenêtre) -> DataFrame de caractéristiques."""
    df = pd.DataFrame(flows)
    if df.empty:
        return df
    pk = (df["fwd_packets"] + df["bwd_packets"]).clip(lower=1)
    by = df["fwd_bytes"] + df["bwd_bytes"]
    dur = df["duration"].clip(lower=1e-3)
    df["proto_code"] = df["proto"].map(PROTOS).fillna(0).astype(int)
    df["pkt_size_mean"] = by / pk
    df["pkt_rate"] = (pk / dur).clip(upper=1e6)
    df["byte_rate"] = (by / dur).clip(upper=1e9)
    df["bwd_ratio"] = df["bwd_packets"] / pk
    if "tls" not in df.columns:
        df["tls"] = 0
    df["tls"] = (df["tls"].fillna(0).astype(int) | df["dst_port"].isin(TLS_PORTS).astype(int))
    return df


def feature_matrix(df):
    return df[FEATURES].astype(float).replace([np.inf, -np.inf], 0).fillna(0)

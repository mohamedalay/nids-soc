"""Détection par signatures : règles explicites, seuils réglables, résultat explicable."""
import numpy as np
import pandas as pd

BAD_PORTS = {4444, 31337, 1337, 6667, 12345}
ADMIN_PORTS = {21, 22, 23, 3389, 5900}

RULES = [
    {"id": "SIG-DOS", "key": "dos", "label": "dos",
     "desc": "Trop de connexions vers une même cible sans réponse (SYN flood / flood UDP) "
             "ou une source qui sature le réseau.", "setting": "sig_dos_conn"},
    {"id": "SIG-SCAN", "key": "portscan", "label": "portscan",
     "desc": "Une source sonde de nombreux ports distincts avec de très petits paquets SYN.",
     "setting": "sig_portscan_ports"},
    {"id": "SIG-BRUTE", "key": "brute", "label": "suspicious",
     "desc": "Connexions répétées vers un port d'administration (SSH, RDP, Telnet, FTP, VNC).",
     "setting": "sig_brute_conn"},
    {"id": "SIG-PORT", "key": "badport", "label": "suspicious",
     "desc": "Connexion vers un port classique de porte dérobée (4444, 31337, 1337, 6667, 12345).",
     "setting": None},
]


class SignatureEngine:
    def __init__(self, settings):
        s = settings
        self.t_ports = int(s.get("sig_portscan_ports", 12))
        self.t_dos = int(s.get("sig_dos_conn", 120))
        self.t_brute = int(s.get("sig_brute_conn", 8))
        self.enabled = {k: str(s.get(f"sig_en_{k}", "1")) == "1"
                        for k in ("portscan", "dos", "brute", "badport")}

    def apply(self, df):
        """Retourne (labels, règles) alignés sur df. Priorité : dos > portscan > brute > badport."""
        n = len(df)
        labels = np.full(n, "normal", dtype=object)
        rules = np.full(n, "", dtype=object)
        if n == 0:
            return labels, rules
        tiny = (df["fwd_bytes"] / df["fwd_packets"].clip(lower=1)) <= 100
        conds = [
            ("dos", "SIG-DOS", "dos",
             (df["src_distinct_ports"] < self.t_ports) &  # beaucoup de ports distincts = scan, pas flood
             (((df["dst_conn_count"] >= self.t_dos) & (df["bwd_ratio"] < 0.1)) |
              (df["src_conn_count"] >= self.t_dos * 1.5))),
            ("portscan", "SIG-SCAN", "portscan",
             (df["src_distinct_ports"] >= self.t_ports) & (df["fwd_packets"] <= 3) & tiny),
            ("brute", "SIG-BRUTE", "suspicious",
             df["dst_port"].isin(ADMIN_PORTS) & (df["src_conn_count"] >= self.t_brute)),
            ("badport", "SIG-PORT", "suspicious", df["dst_port"].isin(BAD_PORTS)),
        ]
        for key, rule_id, label, mask in reversed(conds):  # la dernière écriture = priorité haute
            if self.enabled[key]:
                m = mask.to_numpy()
                labels[m] = label
                rules[m] = rule_id
        return labels, rules

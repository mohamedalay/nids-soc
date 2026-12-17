"""Générateur de trafic SYNTHÉTIQUE pour le laboratoire (aucun paquet n'est émis sur le réseau).

Il produit des *enregistrements de flux* (métadonnées) étiquetés : normal, portscan, dos, suspicious.
Des cas volontairement difficiles (scan lent, flash crowd, HTTP flood, sessions SSH légitimes)
créent un chevauchement entre classes pour que les scores restent réalistes et non triviaux.
Toutes les données issues de ce module sont marquées source='simulation' dans l'interface.
"""
import numpy as np

from .features import CLASSES, WindowAggregator, to_frame

CLIENTS = [f"192.168.1.{i}" for i in range(10, 70)]
INTERNAL_SERVERS = [f"10.0.0.{i}" for i in (5, 10, 20, 30, 40)]
EXTERNAL = [f"93.184.{a}.{b}" for a in (216, 217) for b in range(1, 16)]
ATTACKERS = [f"203.0.113.{i}" for i in range(2, 60)] + [f"198.51.100.{i}" for i in range(2, 60)]


class LabTrafficGenerator:
    def __init__(self, seed=42):
        self.rng = np.random.default_rng(seed)
        self._pending = []  # flux d'attaque pas encore « arrivés » (diffusés au fil du temps réel)

    # ---- utilitaires -------------------------------------------------
    def _pick(self, seq):
        return seq[int(self.rng.integers(len(seq)))]

    def _flow(self, ts, src, dst, dport, proto, fwd_pk, bwd_pk, fwd_b, bwd_b, dur, syn, rst, label):
        return {"ts": float(ts), "src_ip": src, "dst_ip": dst,
                "src_port": int(self.rng.integers(1024, 65535)), "dst_port": int(dport),
                "proto": proto, "duration": float(max(dur, 0.0)),
                "fwd_packets": int(max(fwd_pk, 1)), "bwd_packets": int(max(bwd_pk, 0)),
                "fwd_bytes": int(max(fwd_b, 40)), "bwd_bytes": int(max(bwd_b, 0)),
                "syn_count": int(syn), "rst_count": int(rst), "true_label": label}

    # ---- trafic normal -----------------------------------------------
    def _normal_flow(self, ts, client=None):
        r = self.rng
        client = client or self._pick(CLIENTS)
        kind = r.choice(["https", "http", "dns", "ssh", "mail", "ntp", "ping", "other"],
                        p=[.44, .13, .20, .03, .05, .02, .03, .10])
        server = self._pick(INTERNAL_SERVERS) if r.random() < .5 else self._pick(EXTERNAL)
        if kind in ("https", "http"):
            fp = 1 + int(r.lognormal(1.8, .9)); bp = max(1, int(fp * r.uniform(.9, 3)))
            return self._flow(ts, client, server, 443 if kind == "https" else 80, "tcp", fp, bp,
                              fp * r.uniform(70, 300), bp * r.uniform(300, 1300),
                              r.lognormal(-.3, 1.1), 1, int(r.random() < .04), "normal")
        if kind == "dns":
            return self._flow(ts, client, self._pick(INTERNAL_SERVERS[:2]), 53, "udp", 1, 1,
                              r.uniform(60, 90), r.uniform(90, 250), r.uniform(.01, .15), 0, 0, "normal")
        if kind == "ntp":
            return self._flow(ts, client, self._pick(EXTERNAL), 123, "udp", 1, 1, 76, 76,
                              r.uniform(.02, .1), 0, 0, "normal")
        if kind == "ping":
            return self._flow(ts, client, server, 0, "icmp", 4, 4, 4 * 74, 4 * 74, 3.0, 0, 0, "normal")
        if kind == "ssh":
            fp = int(r.uniform(30, 400)); bp = int(fp * r.uniform(.8, 1.4))
            return self._flow(ts, client, self._pick(INTERNAL_SERVERS), 22, "tcp", fp, bp,
                              fp * r.uniform(60, 120), bp * r.uniform(80, 400), r.uniform(20, 900), 1, 0, "normal")
        if kind == "mail":
            fp = 1 + int(r.lognormal(2, .7)); bp = fp
            return self._flow(ts, client, self._pick(INTERNAL_SERVERS), int(r.choice([587, 993, 25])),
                              "tcp", fp, bp, fp * r.uniform(100, 600), bp * r.uniform(80, 500),
                              r.uniform(.3, 6), 1, 0, "normal")
        fp = 1 + int(r.lognormal(1.5, 1)); bp = max(1, int(fp * r.uniform(.5, 2)))
        return self._flow(ts, client, server, int(r.choice([8080, 3306, 5432, 8443, 1883, 5060])),
                          "tcp", fp, bp, fp * 150, bp * 400, r.lognormal(0, 1), 1, 0, "normal")

    def normal(self, n, t0, span):
        """n flux normaux répartis sur [t0, t0+span], avec des rafales de chargement de page."""
        out, ts_all = [], self.rng.uniform(t0, t0 + span, n)
        i = 0
        while i < n:
            if self.rng.random() < .12:  # rafale : une page web ouvre plusieurs connexions
                client, burst = self._pick(CLIENTS), int(self.rng.integers(4, 15))
                for _ in range(min(burst, n - i)):
                    f = self._normal_flow(ts_all[i] + self.rng.uniform(0, 1.5), client)
                    f["dst_port"] = int(self.rng.choice([443, 443, 443, 80])); f["proto"] = "tcp"
                    out.append(f); i += 1
            else:
                out.append(self._normal_flow(ts_all[i])); i += 1
        return out

    def flash_crowd(self, t0):
        """Pic légitime (ex. inscription ouverte) : beaucoup de clients vers un serveur, réponses normales."""
        server, n = self._pick(INTERNAL_SERVERS), int(self.rng.integers(60, 200))
        out = []
        for _ in range(n):
            f = self._normal_flow(t0 + self.rng.uniform(0, 14), self._pick(CLIENTS))
            f.update(dst_ip=server, dst_port=443, proto="tcp"); out.append(f)
        return out

    def admin_sessions(self, t0):
        """Un administrateur ouvre plusieurs sessions SSH légitimes (cas limite pour la règle brute force)."""
        client, server = self._pick(CLIENTS), self._pick(INTERNAL_SERVERS)
        return [self._flow(t0 + self.rng.uniform(0, 8), client, server, 22, "tcp",
                           int(self.rng.uniform(40, 300)), int(self.rng.uniform(40, 300)),
                           self.rng.uniform(3000, 20000), self.rng.uniform(4000, 30000),
                           self.rng.uniform(30, 600), 1, 0, "normal")
                for _ in range(int(self.rng.integers(6, 11)))]

    # ---- attaques ----------------------------------------------------
    def portscan(self, t0, slow=None):
        r = self.rng
        slow = (r.random() < .3) if slow is None else slow
        src = self._pick(ATTACKERS) if r.random() < .8 else self._pick(CLIENTS)
        dst = self._pick(INTERNAL_SERVERS)
        n = int(r.integers(14, 30)) if slow else int(r.integers(30, 300))
        span = r.uniform(30, 60) if slow else r.uniform(1, 6)
        ports = r.choice(np.arange(1, 10000), size=n, replace=False)
        out = []
        for p, ts in zip(ports, np.sort(r.uniform(t0, t0 + span, n))):
            state = r.choice(["filtered", "closed", "open"], p=[.5, .4, .1])
            out.append(self._flow(ts, src, dst, p, "tcp", 1 + int(r.random() < .15),
                                  0 if state == "filtered" else 1,
                                  r.uniform(40, 60), 0 if state == "filtered" else r.uniform(40, 60),
                                  r.uniform(.0005, 1.5) if state == "filtered" else r.uniform(.0005, .05),
                                  1, int(state != "filtered"), "portscan"))
        return out

    def dos(self, t0, kind=None):
        r = self.rng
        kind = kind or r.choice(["syn", "udp", "http"], p=[.5, .25, .25])
        target, out = self._pick(INTERNAL_SERVERS), []
        if kind == "syn":
            n, span = int(r.integers(130, 700)), r.uniform(2, 8)
            spoof = r.random() < .6
            bots = [self._pick(ATTACKERS) for _ in range(int(r.integers(2, 30)))]
            for ts in np.sort(r.uniform(t0, t0 + span, n)):
                src = f"{r.integers(11, 223)}.{r.integers(0, 255)}.{r.integers(0, 255)}.{r.integers(1, 255)}" \
                    if spoof else self._pick(bots)
                k = int(r.integers(1, 4))
                out.append(self._flow(ts, src, target, int(r.choice([80, 443])), "tcp", k,
                                      int(r.random() < .1), k * r.uniform(40, 60), 0,
                                      r.choice([0.0, 0.001, 3.0]), k, 0, "dos"))
        elif kind == "udp":
            n, span, bots = int(r.integers(130, 500)), r.uniform(2, 8), [self._pick(ATTACKERS) for _ in range(6)]
            for ts in np.sort(r.uniform(t0, t0 + span, n)):
                k = int(r.integers(1, 6))
                out.append(self._flow(ts, self._pick(bots), target, int(r.choice([53, 123, 1900, 11211])),
                                      "udp", k, 0, k * r.uniform(500, 1400), 0, r.uniform(0, .05), 0, 0, "dos"))
        else:  # HTTP flood : connexions complètes, difficile à distinguer d'un flash crowd
            n, span, bots = int(r.integers(120, 320)), r.uniform(6, 14), [self._pick(ATTACKERS) for _ in range(int(r.integers(3, 10)))]
            for ts in np.sort(r.uniform(t0, t0 + span, n)):
                fp = int(r.integers(2, 8)); bp = int(fp * r.uniform(.5, 1.5))
                out.append(self._flow(ts, self._pick(bots), target, 443, "tcp", fp, bp,
                                      fp * r.uniform(80, 200), bp * r.uniform(200, 900),
                                      r.uniform(.05, .6), 1, 0, "dos"))
        return out

    def suspicious(self, t0, kind=None):
        r = self.rng
        kind = kind or r.choice(["brute", "beacon", "exfil"], p=[.5, .3, .2])
        out = []
        if kind == "brute":
            src, dst, port = self._pick(ATTACKERS), self._pick(INTERNAL_SERVERS), int(r.choice([22, 22, 3389, 21, 23]))
            n, span = int(r.integers(10, 60)), r.uniform(10, 60)
            for ts in np.sort(r.uniform(t0, t0 + span, n)):
                fp, bp = int(r.integers(4, 11)), int(r.integers(3, 9))
                out.append(self._flow(ts, src, dst, port, "tcp", fp, bp, fp * r.uniform(80, 160),
                                      bp * r.uniform(60, 140), r.uniform(.2, 2), 1, int(r.random() < .5), "suspicious"))
        elif kind == "beacon":
            src, dst = self._pick(CLIENTS), self._pick(EXTERNAL)
            port = int(r.choice([4444, 31337, 8081, int(r.integers(20000, 60000))]))
            for k in range(int(r.integers(15, 40))):
                out.append(self._flow(t0 + k * r.uniform(5, 9), src, dst, port, "tcp",
                                      int(r.integers(3, 8)), int(r.integers(3, 8)), r.uniform(200, 500),
                                      r.uniform(150, 400), r.uniform(1, 4), 1, 0, "suspicious"))
        else:
            src, dst = self._pick(CLIENTS), self._pick(EXTERNAL)
            for k in range(int(r.integers(1, 5))):
                fp = int(r.integers(5000, 90000))
                out.append(self._flow(t0 + k * 3, src, dst, int(r.choice([8443, 4443, 9001])), "tcp", fp,
                                      int(fp * r.uniform(.02, .1)), fp * r.uniform(900, 1400),
                                      fp * 5, r.uniform(30, 600), 1, 0, "suspicious"))
        return out

    # ---- jeux de données ---------------------------------------------
    def event(self, kind, t0):
        return {"portscan": self.portscan, "dos": self.dos, "suspicious": self.suspicious}[kind](t0)

    def build_dataset(self, n_flows=20000, attack_share=0.30):
        """Jeu d'entraînement/test : timeline continue avec trafic normal + événements d'attaque mélangés."""
        n_norm = int(n_flows * (1 - attack_share))
        span = n_norm / 8.0  # ~8 flux normaux par seconde
        flows = self.normal(n_norm, 0.0, span)
        target = n_flows - n_norm
        quota = {"portscan": .25 * target, "dos": .45 * target, "suspicious": .30 * target}
        counts = {k: 0 for k in quota}
        while any(counts[k] < quota[k] for k in quota):
            kind = min(quota, key=lambda k: counts[k] / quota[k])  # classe la moins remplie d'abord
            ev = self.event(kind, float(self.rng.uniform(0, span)))
            flows += ev; counts[kind] += len(ev)
        for _ in range(max(2, int(span / 400))):  # cas limites légitimes
            flows += self.flash_crowd(float(self.rng.uniform(0, span)))
            flows += self.admin_sessions(float(self.rng.uniform(0, span)))
        agg = WindowAggregator(10.0)
        agg.process(flows)
        return to_frame(flows)

    def live_batch(self, now, interval, scenario="mixed", rate=8.0):
        """Lot « temps réel » simulé : trafic normal + attaque éventuelle selon le scénario.

        Un événement d'attaque dure parfois des dizaines de secondes : ses flux sont mis en file d'attente et
        n'être émis que lorsque leur horodatage est atteint (aucun flux n'est daté dans le futur)."""
        n = max(1, int(rate * interval * self.rng.uniform(.7, 1.3)))
        flows = self.normal(n, now - interval, interval)
        p_event = {"normal": 0.0, "mixed": 0.06, "portscan": 0.35, "dos": 0.35, "suspicious": 0.35}.get(scenario, 0.06)
        if self.rng.random() < p_event:
            kind = scenario if scenario in ("portscan", "dos", "suspicious") else \
                str(self.rng.choice(["portscan", "dos", "suspicious"], p=[.35, .3, .35]))
            self._pending += self.event(kind, now - interval)
        if scenario == "mixed" and self.rng.random() < .01:
            self._pending += self.flash_crowd(now - interval)
        due = [f for f in self._pending if f["ts"] <= now]
        self._pending = [f for f in self._pending if f["ts"] > now]
        for f in flows:
            f["ts"] = min(f["ts"], now)
        return flows + due

    def history(self, now, days=7, normal_per_hour=180, events_per_hour=0.18):
        """Génère des lots horaires pour remplir l'historique (source='simulation')."""
        r = self.rng
        for h in range(int(days * 24), 0, -1):
            t0 = now - h * 3600
            flows = self.normal(int(normal_per_hour * r.uniform(.6, 1.4)), t0, 3600)
            for _ in range(int(r.poisson(events_per_hour))):
                kind = str(r.choice(["portscan", "dos", "suspicious"], p=[.4, .25, .35]))
                flows += self.event(kind, t0 + float(r.uniform(0, 3300)))
            if r.random() < .03:
                flows += self.flash_crowd(t0 + float(r.uniform(0, 3300)))
            yield flows

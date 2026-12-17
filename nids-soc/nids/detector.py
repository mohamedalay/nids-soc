"""Pipeline de détection hybride : signatures + modèle ML, scoring du risque, création des alertes."""
import time
from collections import Counter

import numpy as np

from .features import WindowAggregator, to_frame
from .signatures import ADMIN_PORTS, SignatureEngine

ATTACK_LABELS = ("portscan", "dos", "suspicious", "anomaly")
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC"}

FLOW_COLS = ["ts", "src_ip", "dst_ip", "src_port", "dst_port", "proto", "duration", "fwd_packets",
             "bwd_packets", "fwd_bytes", "bwd_bytes", "syn_count", "rst_count", "tls",
             "src_conn_count", "src_distinct_ports", "dst_conn_count", "true_label", "sig_label",
             "sig_rule", "ml_label", "ml_model", "ml_score", "final_label", "risk", "detector",
             "source", "pred_ms"]


def decide(sig, ml, conf):
    """Combine signature et ML. Retourne (label_final, détecteur, risque) - tableaux numpy."""
    sig_att, ml_att = sig != "normal", np.isin(ml, ATTACK_LABELS)
    final = np.where(sig_att, sig, np.where(ml_att, ml, "normal")).astype(object)
    detector = np.where(sig_att & ml_att, "signature+ml", np.where(sig_att, "signature",
                        np.where(ml_att, "ml", ""))).astype(object)
    both, attack = sig_att & ml_att, final != "normal"
    risk = np.full(len(final), "low", dtype=object)
    risk[final == "dos"] = np.where(both[final == "dos"], "critical", "high")
    risk[final == "portscan"] = np.where(both[final == "portscan"], "high", "medium")
    risk[final == "suspicious"] = np.where(both[final == "suspicious"], "high", "medium")
    anom = final == "anomaly"
    risk[anom] = np.where(conf[anom] >= 0.6, "medium", "low")
    risk[~attack] = "low"
    return final, detector, risk


def _describe(label, g):
    n = len(g)
    srcs, dst = g["src_ip"].nunique(), g["dst_ip"].mode().iat[0]
    port = int(g["dst_port"].mode().iat[0])
    if label == "dos":
        if (g["proto"] == "udp").mean() > .5:
            kind = "Flood UDP"
        elif g["bwd_ratio"].mean() < .1:
            kind = "SYN flood détecté"
        else:
            kind = "Pic de requêtes (HTTP flood probable)"
        return f"{kind} : {n} flux vers {dst}:{port} ({srcs} source{'s' if srcs > 1 else ''})"
    if label == "portscan":
        return f"Scan de {g['dst_port'].nunique()} ports distincts vers {dst} ({n} flux)"
    if label == "suspicious":
        if port in ADMIN_PORTS:
            return f"{n} connexions répétées vers {dst}:{port} ({SERVICES.get(port, 'admin')}) - brute force probable"
        return f"Connexions suspectes vers {dst}:{port} ({n} flux)"
    return f"Comportement réseau inhabituel : {n} flux (score moyen {g['ml_score'].mean():.2f})"


def _upsert_alerts(conn, df, source):
    flagged = df[df["final_label"] != "normal"]
    created = 0
    if flagged.empty:
        return created
    for (label, key), g in flagged.groupby(
            ["final_label", flagged["dst_ip"].where(flagged["final_label"] == "dos", flagged["src_ip"])]):
        sev = max(g["risk"], key=lambda s: SEV_ORDER[s])
        first, last = float(g["ts"].min()), float(g["ts"].max())
        det = "signature+ml" if (g["detector"] == "signature+ml").any() else g["detector"].mode().iat[0]
        srcs = g["src_ip"].nunique()
        shown_src = g["src_ip"].mode().iat[0] if srcs == 1 or label != "dos" else f"{srcs} sources"
        col = "dst_ip" if label == "dos" else "src_ip"
        row = conn.execute(f"SELECT id, severity, flow_count FROM alerts WHERE label=? AND {col}=? "
                           "AND status='open' AND last_ts >= ? ORDER BY last_ts DESC LIMIT 1",
                           (label, key, first - 60)).fetchone()
        detail = _describe(label, g)
        if row:
            new_sev = sev if SEV_ORDER[sev] > SEV_ORDER[row["severity"]] else row["severity"]
            conn.execute("UPDATE alerts SET last_ts=MAX(last_ts, ?), flow_count=flow_count+?, severity=?, detail=? "
                         "WHERE id=?", (last, len(g), new_sev, detail, row["id"]))
        else:
            dst_ip = key if label == "dos" else g["dst_ip"].mode().iat[0]
            conn.execute("INSERT INTO alerts(ts,last_ts,src_ip,dst_ip,label,severity,detail,flow_count,detector,status,source) "
                         "VALUES (?,?,?,?,?,?,?,?,?, 'open', ?)",
                         (first, last, shown_src, dst_ip, label, sev, detail, len(g), det, source))
            created += 1
    return created


def process_flows(conn, flows, source, settings, registry, aggregator=None, now=None):
    """Analyse un lot de flux validés, les enregistre et génère les alertes. Retourne un résumé."""
    if not flows:
        return {"flows": 0, "attacks": 0, "alerts_created": 0}
    now = now or time.time()
    for f in flows:
        if f.get("ts") is None:
            f["ts"] = now
    (aggregator or WindowAggregator(float(settings.get("window_seconds", 10)))).process(flows)
    df = to_frame(flows)
    t0 = time.perf_counter()
    sig, rules = SignatureEngine(settings).apply(df)
    model = settings.get("active_model", "random_forest")
    ml, conf = registry.predict(model, df)
    final, detector, risk = decide(sig, ml, conf)
    pred_ms = (time.perf_counter() - t0) / len(df) * 1000
    df["sig_label"], df["sig_rule"], df["ml_label"] = sig, rules, ml
    df["ml_model"], df["ml_score"] = model, np.round(conf, 4)
    df["final_label"], df["detector"], df["risk"] = final, detector, risk
    df["source"], df["pred_ms"] = source, round(pred_ms, 5)
    if "true_label" not in df.columns:
        df["true_label"] = None
    df["true_label"] = df["true_label"].where(df["true_label"].notna(), None)
    rows = df[FLOW_COLS].astype(object).where(df[FLOW_COLS].notna(), None).values.tolist()
    conn.executemany(f"INSERT INTO flows({','.join(FLOW_COLS)}) VALUES ({','.join('?' * len(FLOW_COLS))})", rows)
    created = _upsert_alerts(conn, df, source)
    conn.commit()
    counts = Counter(final)
    results = df[["src_ip", "dst_ip", "dst_port", "proto", "final_label", "risk", "detector", "sig_rule",
                  "ml_label", "ml_score"]].head(500).astype(object).where(lambda d: d.notna(), None)
    return {"flows": len(df), "attacks": int((final != "normal").sum()), "alerts_created": created,
            "by_label": dict(counts), "pred_ms_per_flow": round(pred_ms, 4), "model": model,
            "results": results.to_dict("records")}

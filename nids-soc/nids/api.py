"""API REST JSON. Toutes les routes exigent une session admin (+ jeton CSRF pour les écritures)."""
import csv
import io
import logging
import math
import threading
import time

import pandas as pd
from flask import Blueprint, Response, current_app, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from . import __version__
from .auth import api_guard
from .capture import list_interfaces
from .db import connect, get_db, get_settings, load_metrics, save_metrics, set_setting
from .detector import SEV_ORDER, process_flows
from .features import CLASSES, FEATURES, RAW_FIELDS, WindowAggregator, ValidationError, to_frame, validate_flow
from .ml import MODEL_KIND, MODEL_LABELS, MODEL_NAMES, train_all
from .signatures import RULES, SignatureEngine
from .traffic_gen import LabTrafficGenerator

log = logging.getLogger("nids.api")
bp = Blueprint("api", __name__, url_prefix="/api")
bp.before_request(api_guard)

RANGES = {"1h": (3600, 120), "6h": (21600, 600), "24h": (86400, 1800), "7d": (604800, 14400)}
SOURCES = {"all", "simulation", "capture", "csv", "api"}
PORT_NAMES = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
              123: "NTP", 443: "HTTPS", 587: "SMTP-sub", 993: "IMAPS", 3306: "MySQL", 3389: "RDP",
              5432: "PostgreSQL", 8080: "HTTP-alt", 8443: "HTTPS-alt", 0: "ICMP"}
LEVEL_MSG = {"critical": "Attaque critique en cours, intervention immédiate recommandée !",
             "high": "Activité suspecte en hausse détectée !",
             "medium": "Quelques comportements inhabituels à surveiller.",
             "low": "Aucune menace significative sur la dernière heure."}


def err(msg, code=400):
    return jsonify(error=msg), code


def _src_clause(source, prefix=""):
    if source in SOURCES and source != "all":
        return f" AND {prefix}source = ?", [source]
    return "", []


def _args_range():
    r = request.args.get("range", "1h")
    return (r if r in RANGES else "1h"), (request.args.get("source", "all"))


def _int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(request.args.get(name, default))))
    except (TypeError, ValueError):
        return default


@bp.get("/health")
def health():
    return jsonify(status="ok", version=__version__)


# ------------------------------------------------------------------ DASHBOARD
def _totals(db, t0, t1, source):
    sc, sp = _src_clause(source)
    r = db.execute("SELECT COUNT(*) n, COALESCE(SUM(fwd_packets+bwd_packets),0) pk, "
                   "COALESCE(SUM(final_label='normal'),0) normal, COALESCE(SUM(final_label!='normal'),0) susp "
                   f"FROM flows WHERE ts>=? AND ts<?{sc}", [t0, t1] + sp).fetchone()
    a = db.execute(f"SELECT COUNT(*) FROM alerts WHERE last_ts>=? AND last_ts<?{sc}", [t0, t1] + sp).fetchone()[0]
    return {"flows": r["n"], "packets": r["pk"], "normal": r["normal"], "suspicious": r["susp"], "alerts": a}


def _delta(cur, prev):
    return None if not prev else round((cur - prev) / prev * 100, 1)


@bp.get("/dashboard")
def dashboard():
    db, (rng, source) = get_db(), _args_range()
    span, bucket = RANGES[rng]
    now = time.time()
    t0 = now - span
    cur, prev = _totals(db, t0, now + 1, source), _totals(db, t0 - span, t0, source)
    sc, sp = _src_clause(source)

    n_b = span // bucket
    rows = db.execute("SELECT CAST((ts-?)/? AS INT) k, "
                      "SUM(CASE WHEN final_label='normal' THEN fwd_packets+bwd_packets ELSE 0 END) normal, "
                      "SUM(CASE WHEN final_label!='normal' AND risk!='critical' THEN fwd_packets+bwd_packets ELSE 0 END) susp, "
                      "SUM(CASE WHEN risk='critical' THEN fwd_packets+bwd_packets ELSE 0 END) crit, "
                      "SUM(final_label='normal') nf, SUM(final_label!='normal') sf "
                      f"FROM flows WHERE ts>=?{sc} GROUP BY k", [t0, bucket, t0] + sp).fetchall()
    arows = {r["k"]: r["n"] for r in db.execute(
        f"SELECT CAST((last_ts-?)/? AS INT) k, COUNT(*) n FROM alerts WHERE last_ts>=?{sc} GROUP BY k", [t0, bucket, t0] + sp)}
    tl = {"t": [int((t0 + k * bucket) * 1000) for k in range(n_b)], "normal": [0] * n_b, "suspicious": [0] * n_b,
          "critical": [0] * n_b, "spark_share": [0] * n_b, "spark_susp": [0] * n_b, "spark_alerts": [0] * n_b}
    for r in rows:
        k = min(max(r["k"], 0), n_b - 1)
        tl["normal"][k], tl["suspicious"][k], tl["critical"][k] = r["normal"] or 0, r["susp"] or 0, r["crit"] or 0
        tot = (r["nf"] or 0) + (r["sf"] or 0)
        tl["spark_share"][k] = round((r["nf"] or 0) / tot * 100, 1) if tot else 0
        tl["spark_susp"][k] = round((r["sf"] or 0) / tot * 100, 1) if tot else 0
    for k, n in arows.items():
        if 0 <= k < n_b:
            tl["spark_alerts"][k] = n

    dist = {r["final_label"]: r["n"] for r in db.execute(
        f"SELECT final_label, COUNT(*) n FROM flows WHERE ts>=?{sc} GROUP BY final_label", [t0] + sp)}

    hour = db.execute("SELECT severity FROM alerts WHERE last_ts>=? AND status!='false_positive'", (now - 3600,)).fetchall()
    level = max((r["severity"] for r in hour), key=lambda s: SEV_ORDER[s], default="low")
    recent = [dict(r) for r in db.execute(f"SELECT id, last_ts ts, label, src_ip, detail, severity, status FROM alerts "
                                          f"WHERE 1=1{sc} ORDER BY last_ts DESC LIMIT 6", sp)]
    metrics = load_metrics(db)
    active = get_settings(db)["active_model"]
    model = None
    if active in metrics:
        model = {"name": MODEL_LABELS[active], "kind": metrics[active]["headline_kind"],
                 "trained_at": metrics[active]["trained_at"], **metrics[active]["headline"]}
    open_alerts = db.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]
    mon = current_app.extensions["nids"].monitor.status()
    last = db.execute("SELECT MAX(ts) FROM flows").fetchone()[0]
    pct = lambda x: round(x / cur["flows"] * 100, 1) if cur["flows"] else 0.0
    ppct = lambda x: round(x / prev["flows"] * 100, 1) if prev["flows"] else None
    return jsonify(
        range=rng, now=now,
        cards={"packets": cur["packets"], "packets_delta": _delta(cur["packets"], prev["packets"]),
               "normal_pct": pct(cur["normal"]), "normal_delta": None if ppct(prev["normal"]) is None else round(pct(cur["normal"]) - ppct(prev["normal"]), 1),
               "susp_pct": pct(cur["suspicious"]), "susp_delta": None if ppct(prev["suspicious"]) is None else round(pct(cur["suspicious"]) - ppct(prev["suspicious"]), 1),
               "alerts": cur["alerts"], "alerts_delta": _delta(cur["alerts"], prev["alerts"]), "flows": cur["flows"]},
        timeline=tl, distribution={"counts": dist, "total": cur["flows"]},
        risk={"level": level, "message": LEVEL_MSG[level], "alerts_last_hour": len(hour)},
        recent_alerts=recent, model=model, open_alerts=open_alerts, monitor=mon, last_flow_ts=last,
        models_ready=bool(metrics))


# ------------------------------------------------------------------ FLUX / HISTORIQUE
def _flow_filters():
    a, where, p = request.args, ["1=1"], []
    if a.get("label") in CLASSES + ["anomaly"]:
        where.append("final_label=?"); p.append(a["label"])
    if a.get("attacks") == "1":
        where.append("final_label!='normal'")
    if a.get("risk") in SEV_ORDER:
        where.append("risk=?"); p.append(a["risk"])
    if a.get("detector") in ("signature", "ml", "signature+ml"):
        where.append("detector=?"); p.append(a["detector"])
    if a.get("source") in SOURCES - {"all"}:
        where.append("source=?"); p.append(a["source"])
    q = (a.get("q") or "").strip()[:64]
    if q:
        where.append("(src_ip LIKE ? OR dst_ip LIKE ?)"); p += [f"%{q}%", f"%{q}%"]
    for key, op in (("from", ">="), ("to", "<=")):
        try:
            if a.get(key):
                where.append(f"ts{op}?"); p.append(float(a[key]))
        except ValueError:
            pass
    return " AND ".join(where), p


@bp.get("/flows")
def flows_list():
    db, (where, p) = get_db(), _flow_filters()
    page, per = _int("page", 1, 1, 10**6), _int("per_page", 25, 5, 200)
    total = db.execute(f"SELECT COUNT(*) FROM flows WHERE {where}", p).fetchone()[0]
    rows = db.execute(f"SELECT id, ts, src_ip, dst_ip, dst_port, proto, fwd_packets+bwd_packets packets, "
                      f"fwd_bytes+bwd_bytes bytes, duration, final_label, risk, detector, sig_rule, ml_label, ml_model, "
                      f"ml_score, true_label, source FROM flows WHERE {where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                      p + [per, (page - 1) * per]).fetchall()
    return jsonify(items=[dict(r) for r in rows], total=total, page=page, per_page=per,
                   pages=max(1, math.ceil(total / per)))


@bp.get("/flows/export.csv")
def flows_export():
    db, (where, p) = get_db(), _flow_filters()
    rows = db.execute(f"SELECT ts, src_ip, dst_ip, src_port, dst_port, proto, duration, fwd_packets, bwd_packets, "
                      f"fwd_bytes, bwd_bytes, syn_count, rst_count, final_label, risk, detector, sig_rule, ml_label, "
                      f"ml_model, ml_score, source FROM flows WHERE {where} ORDER BY ts DESC LIMIT 50000", p).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    if rows:
        w.writerow(rows[0].keys())
        w.writerows([tuple(r) for r in rows])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=detections.csv"})


@bp.get("/flows/template.csv")
def flows_template():
    sample = "ts,src_ip,dst_ip,src_port,dst_port,proto,duration,fwd_packets,bwd_packets,fwd_bytes,bwd_bytes,syn_count,rst_count,true_label\n" \
             ",192.168.1.20,10.0.0.5,51522,443,tcp,0.8,9,12,1200,9800,1,0,normal\n" \
             ",203.0.113.9,10.0.0.5,40111,2222,tcp,0.001,1,0,44,0,1,0,portscan\n"
    return Response(sample, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=flows_template.csv"})


def _ingest(raw_flows, source):
    if len(raw_flows) > current_app.config["MAX_FLOWS_PER_REQUEST"]:
        return err(f"Maximum {current_app.config['MAX_FLOWS_PER_REQUEST']} flux par requête")
    valid, errors = [], []
    for i, raw in enumerate(raw_flows):
        try:
            f = validate_flow(raw)
            tl = str(raw.get("true_label") or "").strip().lower()
            f["true_label"] = tl if tl in CLASSES else None
            valid.append(f)
        except ValidationError as exc:
            errors.append({"row": i + 1, "error": str(exc)})
    if not valid:
        return jsonify(error="Aucun flux valide", invalid=len(errors), errors=errors[:5]), 400
    db, ext = get_db(), current_app.extensions["nids"]
    res = process_flows(db, valid, source, get_settings(db), ext.registry)
    res.update(invalid=len(errors), errors=errors[:5], ml_ready=bool(ext.registry.available()))
    return jsonify(res)


@bp.post("/flows/analyze")
def flows_analyze():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("flows"), list) or not data["flows"]:
        return err("Corps JSON attendu : {\"flows\": [ ... ]}")
    return _ingest(data["flows"], "api")


@bp.post("/flows/upload")
def flows_upload():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith(".csv"):
        return err("Envoyez un fichier .csv (voir le modèle téléchargeable)")
    try:
        df = pd.read_csv(f.stream, nrows=current_app.config["MAX_FLOWS_PER_REQUEST"] + 1, dtype=str).fillna("")
    except Exception:
        return err("CSV illisible : vérifiez l'encodage UTF-8 et les en-têtes")
    missing = [c for c in RAW_FIELDS if c != "ts" and c not in df.columns]
    if missing:
        return err("Colonnes manquantes : " + ", ".join(missing))
    return _ingest(df.to_dict("records"), "csv")


# ------------------------------------------------------------------ TRAFFIC ANALYSIS
@bp.get("/traffic")
def traffic():
    db, (rng, source) = get_db(), _args_range()
    t0 = time.time() - RANGES[rng][0]
    sc, sp = _src_clause(source)
    base, bp_ = f"FROM flows WHERE ts>=?{sc}", [t0] + sp
    q = lambda sql, extra=(): [dict(r) for r in db.execute(sql, bp_ + list(extra))]
    totals = db.execute(f"SELECT COUNT(*) n, COALESCE(SUM(fwd_packets+bwd_packets),0) pk, COALESCE(SUM(fwd_bytes+bwd_bytes),0) b, "
                        f"COALESCE(SUM(tls),0) tls, COALESCE(SUM(CASE WHEN tls=1 THEN fwd_bytes+bwd_bytes ELSE 0 END),0) tls_b {base}", bp_).fetchone()
    sizes = q("SELECT CASE WHEN m<100 THEN '<100' WHEN m<300 THEN '100-300' WHEN m<600 THEN '300-600' "
              "WHEN m<1000 THEN '600-1000' ELSE '>1000' END bucket, COUNT(*) n FROM "
              "(SELECT (fwd_bytes+bwd_bytes)*1.0/MAX(fwd_packets+bwd_packets,1) m " + base + ") GROUP BY bucket")
    order = ["<100", "100-300", "300-600", "600-1000", ">1000"]
    sizes.sort(key=lambda r: order.index(r["bucket"]))
    ports = q("SELECT dst_port port, COUNT(*) flows, SUM(final_label!='normal') flagged " + base + " GROUP BY dst_port ORDER BY flows DESC LIMIT 8")
    for r in ports:
        r["service"] = PORT_NAMES.get(r["port"], "")
    return jsonify(
        range=rng, totals=dict(totals),
        protocols=q("SELECT proto, COUNT(*) flows, SUM(fwd_packets+bwd_packets) packets " + base + " GROUP BY proto ORDER BY flows DESC"),
        top_talkers=q("SELECT src_ip, COUNT(*) flows, SUM(fwd_packets+bwd_packets) packets, SUM(fwd_bytes+bwd_bytes) bytes, "
                      "SUM(final_label!='normal') flagged " + base + " GROUP BY src_ip ORDER BY flows DESC LIMIT 8"),
        top_ports=ports, sizes=sizes,
        classes=q("SELECT final_label label, COUNT(*) flows " + base + " GROUP BY final_label ORDER BY flows DESC"),
        encrypted={"flows": totals["tls"], "clear_flows": totals["n"] - totals["tls"], "bytes": totals["tls_b"],
                   "clear_bytes": totals["b"] - totals["tls_b"]})


# ------------------------------------------------------------------ INTRUSION DETECTION
def _eval(db, flag_expr, sc, sp):
    r = db.execute(f"SELECT SUM(true_label!='normal' AND {flag_expr}) tp, SUM(true_label='normal' AND {flag_expr}) fp, "
                   f"SUM(true_label!='normal' AND NOT ({flag_expr})) fn, SUM(true_label='normal' AND NOT ({flag_expr})) tn "
                   f"FROM flows WHERE true_label IS NOT NULL{sc}", sp).fetchone()
    tp, fp, fn, tn = (r[k] or 0 for k in ("tp", "fp", "fn", "tn"))
    d = lambda a, b: round(a / b, 4) if b else 0.0
    pr, rc = d(tp, tp + fp), d(tp, tp + fn)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": pr, "recall": rc,
            "f1": d(2 * pr * rc, pr + rc), "fpr": d(fp, fp + tn)}


@bp.get("/intrusion")
def intrusion():
    db, (rng, source) = get_db(), _args_range()
    t0 = time.time() - RANGES[rng][0]
    sc, sp = _src_clause(source)
    where, p = f"ts>=?{sc}", [t0] + sp
    settings = get_settings(db)
    hits = {r["sig_rule"]: r["n"] for r in db.execute(f"SELECT sig_rule, COUNT(*) n FROM flows WHERE {where} AND sig_rule!='' GROUP BY sig_rule", p)}
    rules = [{"id": r["id"], "label": r["label"], "desc": r["desc"], "enabled": settings.get(f"sig_en_{r['key']}") == "1",
              "threshold": settings.get(r["setting"]) if r["setting"] else None, "hits": hits.get(r["id"], 0)} for r in RULES]
    agree = db.execute(f"SELECT SUM(sig_label!='normal' AND ml_label IN ('portscan','dos','suspicious','anomaly')) both_, "
                       f"SUM(sig_label!='normal' AND ml_label NOT IN ('portscan','dos','suspicious','anomaly')) sig_only, "
                       f"SUM(sig_label='normal' AND ml_label IN ('portscan','dos','suspicious','anomaly')) ml_only, "
                       f"SUM(sig_label='normal' AND ml_label NOT IN ('portscan','dos','suspicious','anomaly')) neither "
                       f"FROM flows WHERE {where}", p).fetchone()
    isml = "ml_label IN ('portscan','dos','suspicious','anomaly')"
    truth = {"n_labeled": db.execute(f"SELECT COUNT(*) FROM flows WHERE true_label IS NOT NULL{sc}", sp).fetchone()[0],
             "signature": _eval(db, "sig_label!='normal'", sc, sp), "ml": _eval(db, isml, sc, sp),
             "hybrid": _eval(db, "final_label!='normal'", sc, sp)}
    latest = [dict(r) for r in db.execute(f"SELECT ts, src_ip, dst_ip, dst_port, final_label, risk, detector, sig_rule, ml_label, ml_score "
                                          f"FROM flows WHERE {where} AND final_label!='normal' ORDER BY ts DESC LIMIT 10", p)]
    return jsonify(range=rng, rules=rules, agreement={k: v or 0 for k, v in dict(agree).items()}, truth=truth, latest=latest,
                   by_type=[dict(r) for r in db.execute(f"SELECT final_label label, COUNT(*) n FROM flows WHERE {where} AND final_label!='normal' GROUP BY final_label", p)],
                   by_detector=[dict(r) for r in db.execute(f"SELECT detector, COUNT(*) n FROM flows WHERE {where} AND detector!='' GROUP BY detector", p)],
                   active_model=settings["active_model"])


# ------------------------------------------------------------------ ALERTES
@bp.get("/alerts")
def alerts_list():
    db, a = get_db(), request.args
    where, p = ["1=1"], []
    for col, allowed in (("status", ("open", "acknowledged", "resolved", "false_positive")), ("severity", tuple(SEV_ORDER)),
                         ("label", tuple(CLASSES + ["anomaly"]))):
        if a.get(col) in allowed:
            where.append(f"{col}=?"); p.append(a[col])
    q = (a.get("q") or "").strip()[:64]
    if q:
        where.append("(src_ip LIKE ? OR dst_ip LIKE ? OR detail LIKE ?)"); p += [f"%{q}%"] * 3
    w = " AND ".join(where)
    page, per = _int("page", 1, 1, 10**6), _int("per_page", 20, 5, 100)
    total = db.execute(f"SELECT COUNT(*) FROM alerts WHERE {w}", p).fetchone()[0]
    rows = db.execute(f"SELECT * FROM alerts WHERE {w} ORDER BY last_ts DESC LIMIT ? OFFSET ?", p + [per, (page - 1) * per]).fetchall()
    stats = {r["status"]: r["n"] for r in db.execute("SELECT status, COUNT(*) n FROM alerts GROUP BY status")}
    sev = {r["severity"]: r["n"] for r in db.execute("SELECT severity, COUNT(*) n FROM alerts WHERE status='open' GROUP BY severity")}
    return jsonify(items=[dict(r) for r in rows], total=total, page=page, pages=max(1, math.ceil(total / per)),
                   by_status=stats, open_by_severity=sev)


@bp.post("/alerts/<int:alert_id>/status")
def alert_status(alert_id):
    status = (request.get_json(silent=True) or {}).get("status")
    if status not in ("open", "acknowledged", "resolved", "false_positive"):
        return err("Statut invalide")
    db = get_db()
    if db.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id)).rowcount == 0:
        return err("Alerte introuvable", 404)
    db.commit()
    log.info("Alerte %s -> %s par %s", alert_id, status, session.get("user"))
    return jsonify(ok=True, id=alert_id, status=status)


@bp.post("/alerts/bulk")
def alerts_bulk():
    body = request.get_json(silent=True) or {}
    ids = body.get("ids")
    status = body.get("status")
    if status not in ("acknowledged", "resolved", "false_positive") or not isinstance(ids, list) or not ids \
            or not all(isinstance(i, int) for i in ids) or len(ids) > 500:
        return err("Requête invalide")
    db = get_db()
    n = db.execute(f"UPDATE alerts SET status=? WHERE id IN ({','.join('?' * len(ids))})", [status] + ids).rowcount
    db.commit()
    return jsonify(ok=True, updated=n)


# ------------------------------------------------------------------ MODÈLES ML
@bp.get("/models")
def models_list():
    db, ext = get_db(), current_app.extensions["nids"]
    metrics, settings = load_metrics(db), get_settings(db)
    avail = ext.registry.available()
    items = []
    for name in MODEL_NAMES:
        m = metrics.get(name)
        items.append({"name": name, "label": MODEL_LABELS[name], "kind": MODEL_KIND[name], "loaded": name in avail,
                      "active": settings["active_model"] == name, "trained_at": m and m["trained_at"],
                      "params": m and m["params"], "headline": m and m["headline"], "headline_kind": m and m["headline_kind"],
                      "train_seconds": m and m["train_seconds"], "predict_ms_single": m and m["predict_ms_single"],
                      "importance": (m or {}).get("importance", [])[:10], "cv_f1_mean": (m or {}).get("cv_f1_mean")})
    job = ext.jobs.get("train")
    return jsonify(models=items, dataset=metrics.get("_dataset"), features=FEATURES,
                   active=settings["active_model"], job=job)


@bp.get("/models/performance")
def models_performance():
    db = get_db()
    metrics = load_metrics(db)
    rows = []
    for name in MODEL_NAMES + ["signature"]:
        m = metrics.get(name)
        if m:
            rows.append({"name": name, "label": MODEL_LABELS[name], "kind": MODEL_KIND[name], "binary": m["binary"],
                         "headline": m["headline"], "headline_kind": m["headline_kind"], "train_seconds": m["train_seconds"],
                         "predict_ms_single": m["predict_ms_single"], "predict_ms_per_1000": m["predict_ms_per_1000"],
                         "multi_confusion": m.get("confusion") if "labels" in m else None, "labels": m.get("labels"),
                         "per_class": m.get("per_class"), "cv": m.get("cv_f1_mean"), "cv_std": m.get("cv_f1_std"),
                         "trained_at": m["trained_at"]})
    return jsonify(models=rows, dataset=metrics.get("_dataset"))


def _job_update(ext, key, **kw):
    ext.jobs.setdefault(key, {}).update(kw)


@bp.post("/models/train")
def models_train():
    ext, app = current_app.extensions["nids"], current_app._get_current_object()
    body = request.get_json(silent=True) or {}
    try:
        n, seed = int(body.get("n_flows", 20000)), int(body.get("seed", 42))
    except (TypeError, ValueError):
        return err("n_flows et seed doivent être des entiers")
    if not 3000 <= n <= 60000 or not 0 <= seed <= 10**6:
        return err("n_flows entre 3000 et 60000, seed entre 0 et 1000000")
    if ext.jobs.get("train", {}).get("state") == "running":
        return err("Un entraînement est déjà en cours", 409)
    _job_update(ext, "train", state="running", progress=0, message="Démarrage…", started=time.time())

    def run():
        conn = connect(app.config["DATABASE_PATH"])
        try:
            res = train_all(app.config["MODEL_DIR"], get_settings(conn), n, seed,
                            lambda msg, pct: _job_update(ext, "train", message=msg, progress=pct))
            for name, m in res["models"].items():
                save_metrics(conn, name, m)
            save_metrics(conn, "_dataset", {"dataset": res["dataset"], "headline": {}, "headline_kind": "", "params": {}})
            ext.registry.reload()
            _job_update(ext, "train", state="done", progress=100, message="Modèles entraînés et chargés")
            log.info("Entraînement terminé (n=%s, seed=%s)", n, seed)
        except Exception as exc:
            log.exception("échec entraînement")
            _job_update(ext, "train", state="error", message=str(exc))
        finally:
            conn.close()
    threading.Thread(target=run, daemon=True, name="nids-train").start()
    return jsonify(ok=True), 202


@bp.post("/models/active")
def models_active():
    name = (request.get_json(silent=True) or {}).get("name")
    ext = current_app.extensions["nids"]
    if name not in MODEL_NAMES:
        return err("Modèle inconnu")
    if name not in ext.registry.available():
        return err("Ce modèle n'est pas encore entraîné")
    db = get_db()
    set_setting(db, "active_model", name); db.commit()
    return jsonify(ok=True, active=name)


@bp.post("/models/predict")
def models_predict():
    """Teste un flux saisi à la main avec la signature et chaque modèle (rien n'est enregistré)."""
    raw = request.get_json(silent=True) or {}
    try:
        f = validate_flow({**raw, "ts": time.time()})
        for k, d in (("src_conn_count", 1), ("src_distinct_ports", 1), ("dst_conn_count", 1)):
            f[k] = max(0, int(raw.get(k, d)))
    except (ValidationError, ValueError, TypeError) as exc:
        return err(str(exc))
    df = to_frame([f])
    db, ext = get_db(), current_app.extensions["nids"]
    t0 = time.perf_counter()
    sig, rules = SignatureEngine(get_settings(db)).apply(df)
    out = {"signature": {"label": sig[0], "rule": rules[0] or None, "ms": round((time.perf_counter() - t0) * 1000, 3)}, "models": {}}
    for name in MODEL_NAMES:
        t0 = time.perf_counter()
        lab, conf = ext.registry.predict(name, df)
        out["models"][name] = {"label": lab[0], "confidence": round(float(conf[0]), 3), "ms": round((time.perf_counter() - t0) * 1000, 3),
                               "available": name in ext.registry.available()}
    return jsonify(out)


# ------------------------------------------------------------------ SURVEILLANCE LIVE
@bp.get("/monitor/status")
def monitor_status():
    return jsonify(current_app.extensions["nids"].monitor.status())


@bp.post("/monitor/start")
def monitor_start():
    body, ext, db = request.get_json(silent=True) or {}, current_app.extensions["nids"], get_db()
    mode, scenario = body.get("mode", "simulation"), body.get("scenario", "mixed")
    if mode not in ("simulation", "capture") or scenario not in ("normal", "mixed", "portscan", "dos", "suspicious"):
        return err("Mode ou scénario invalide")
    s = get_settings(db)
    if mode == "capture":
        if body.get("authorized") is not True:
            return err("Vous devez confirmer être autorisé à surveiller ce réseau", 403)
        try:
            import scapy  # noqa: F401
        except ImportError:
            return err("Scapy n'est pas installé (pip install scapy) - Npcap requis sous Windows", 501)
    ext.monitor.start(mode, scenario, s["capture_interface"], s["capture_filter"])
    set_setting(db, "sim_scenario", scenario); db.commit()
    log.info("Surveillance démarrée par %s (mode=%s)", session.get("user"), mode)
    return jsonify(ext.monitor.status())


@bp.post("/monitor/stop")
def monitor_stop():
    ext = current_app.extensions["nids"]
    ext.monitor.stop()
    return jsonify(ext.monitor.status())


@bp.get("/live")
def live():
    db, since = get_db(), _int("since_id", 0, 0, 10**12)
    now = time.time()
    rows = db.execute("SELECT id, ts, src_ip, dst_ip, dst_port, proto, fwd_packets+bwd_packets packets, fwd_bytes+bwd_bytes bytes, "
                      "final_label, risk, detector, source FROM flows WHERE id>? ORDER BY id DESC LIMIT 60", (since,)).fetchall()
    series = db.execute("SELECT CAST(ts/5 AS INT)*5 t, COUNT(*) flows, SUM(final_label!='normal') attacks, SUM(fwd_packets+bwd_packets) packets "
                        "FROM flows WHERE ts>=? GROUP BY t ORDER BY t", (now - 180,)).fetchall()
    last_id = db.execute("SELECT COALESCE(MAX(id),0) FROM flows").fetchone()[0]
    return jsonify(items=[dict(r) for r in rows], series=[dict(r) for r in series], last_id=last_id, now=now,
                   monitor=current_app.extensions["nids"].monitor.status(), models_ready=bool(current_app.extensions["nids"].registry.available()),
                   open_alerts=db.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0])


@bp.get("/capture/interfaces")
def capture_interfaces():
    return jsonify(interfaces=list_interfaces())


# ------------------------------------------------------------------ PARAMÈTRES & DONNÉES
INT_RANGES = {"window_seconds": (2, 60), "sig_portscan_ports": (3, 500), "sig_dos_conn": (20, 5000),
              "sig_brute_conn": (3, 200), "sim_interval": (1, 10)}


@bp.get("/settings")
def settings_get():
    db = get_db()
    return jsonify(settings=get_settings(db), user=session.get("user"), interfaces=list_interfaces(),
                   db_counts={t: db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("flows", "alerts")},
                   models=current_app.extensions["nids"].registry.available())


@bp.post("/settings")
def settings_set():
    body, db, ext = request.get_json(silent=True) or {}, get_db(), current_app.extensions["nids"]
    clean = {}
    for k, v in body.items():
        if k in INT_RANGES:
            try:
                v = int(v)
            except (TypeError, ValueError):
                return err(f"{k} doit être un entier")
            lo, hi = INT_RANGES[k]
            if not lo <= v <= hi:
                return err(f"{k} doit être entre {lo} et {hi}")
        elif k.startswith("sig_en_") and k in get_settings(db):
            if str(v) not in ("0", "1"):
                return err(f"{k} doit valoir 0 ou 1")
        elif k == "active_model":
            if v not in ext.registry.available():
                return err("Modèle non entraîné ou inconnu")
        elif k == "sim_scenario":
            if v not in ("normal", "mixed", "portscan", "dos", "suspicious"):
                return err("Scénario invalide")
        elif k in ("capture_interface", "capture_filter"):
            if not isinstance(v, str) or len(v) > 200 or any(c in v for c in "\n\r;`$"):
                return err(f"{k} invalide")
        else:
            return err(f"Paramètre inconnu : {k}")
        clean[k] = v
    for k, v in clean.items():
        set_setting(db, k, v)
    db.commit()
    log.info("Paramètres modifiés par %s : %s", session.get("user"), ", ".join(clean))
    return jsonify(ok=True, settings=get_settings(db))


@bp.post("/settings/password")
def settings_password():
    body, db = request.get_json(silent=True) or {}, get_db()
    cur, new = body.get("current", ""), body.get("new", "")
    row = db.execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
    if not row or not check_password_hash(row["password_hash"], cur):
        return err("Mot de passe actuel incorrect", 403)
    if len(new) < 10 or new.lower() == new or new.isalpha():
        return err("Nouveau mot de passe : 10 caractères minimum, avec majuscule et chiffre ou symbole")
    db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), row["id"]))
    db.commit()
    log.info("Mot de passe modifié pour %s", session["user"])
    return jsonify(ok=True)


@bp.post("/data/purge")
def data_purge():
    body, db = request.get_json(silent=True) or {}, get_db()
    scope = body.get("scope")
    if body.get("confirm") is not True or scope not in ("flows", "alerts", "all"):
        return err("Confirmation et portée (flows, alerts, all) requises")
    for t in ("flows", "alerts") if scope == "all" else (scope,):
        db.execute(f"DELETE FROM {t}")
    db.commit()
    db.execute("VACUUM")
    log.warning("Purge '%s' effectuée par %s", scope, session.get("user"))
    return jsonify(ok=True)


@bp.post("/data/demo-history")
def data_history():
    ext, app = current_app.extensions["nids"], current_app._get_current_object()
    try:
        days = int((request.get_json(silent=True) or {}).get("days", 7))
    except (TypeError, ValueError):
        return err("days doit être un entier")
    if not 1 <= days <= 14:
        return err("days entre 1 et 14")
    if not ext.registry.available():
        return err("Entraînez d'abord les modèles (page Machine Learning)")
    if ext.jobs.get("history", {}).get("state") == "running":
        return err("Génération déjà en cours", 409)
    _job_update(ext, "history", state="running", progress=0, message="Génération…")

    def run():
        conn = connect(app.config["DATABASE_PATH"])
        try:
            gen, agg, total, settings = LabTrafficGenerator(int(time.time()) % 100000), None, days * 24, get_settings(conn)
            agg = WindowAggregator(float(settings["window_seconds"]))
            for i, flows in enumerate(gen.history(time.time(), days)):
                process_flows(conn, flows, "simulation", settings, ext.registry, agg, now=max(f["ts"] for f in flows))
                _job_update(ext, "history", progress=int((i + 1) / total * 100), message=f"Heure {i + 1}/{total}")
            _job_update(ext, "history", state="done", progress=100, message="Historique de laboratoire généré")
        except Exception as exc:
            log.exception("échec génération historique")
            _job_update(ext, "history", state="error", message=str(exc))
        finally:
            conn.close()
    threading.Thread(target=run, daemon=True, name="nids-history").start()
    return jsonify(ok=True), 202


@bp.get("/jobs/<name>")
def job_status(name):
    return jsonify(current_app.extensions["nids"].jobs.get(name) or {"state": "idle"})


@bp.get("/about")
def about():
    import flask, numpy, sklearn
    return jsonify(version=__version__, python=__import__("sys").version.split()[0], flask=flask.__version__,
                   sklearn=sklearn.__version__, numpy=numpy.__version__, pandas=pd.__version__)

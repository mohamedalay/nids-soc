"""Accès SQLite : schéma, connexions, paramètres, compte administrateur."""
import json
import sqlite3
from pathlib import Path

from flask import current_app, g
from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
    src_port INTEGER, dst_port INTEGER,
    proto TEXT NOT NULL,
    duration REAL, fwd_packets INTEGER, bwd_packets INTEGER,
    fwd_bytes INTEGER, bwd_bytes INTEGER,
    syn_count INTEGER, rst_count INTEGER, tls INTEGER DEFAULT 0,
    src_conn_count INTEGER, src_distinct_ports INTEGER, dst_conn_count INTEGER,
    true_label TEXT,
    sig_label TEXT, sig_rule TEXT,
    ml_label TEXT, ml_model TEXT, ml_score REAL,
    final_label TEXT NOT NULL, risk TEXT NOT NULL, detector TEXT,
    source TEXT NOT NULL,
    pred_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts);
CREATE INDEX IF NOT EXISTS idx_flows_label ON flows(final_label);
CREATE INDEX IF NOT EXISTS idx_flows_src ON flows(src_ip);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, last_ts REAL NOT NULL,
    src_ip TEXT NOT NULL, dst_ip TEXT,
    label TEXT NOT NULL, severity TEXT NOT NULL,
    detail TEXT, flow_count INTEGER NOT NULL DEFAULT 1,
    detector TEXT, status TEXT NOT NULL DEFAULT 'open', source TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(last_ts);
CREATE TABLE IF NOT EXISTS model_metrics (
    name TEXT PRIMARY KEY, trained_at REAL NOT NULL, metrics_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

DEFAULT_SETTINGS = {
    "active_model": "random_forest",
    "window_seconds": "10",
    "sig_portscan_ports": "12",
    "sig_dos_conn": "120",
    "sig_brute_conn": "8",
    "sig_en_portscan": "1",
    "sig_en_dos": "1",
    "sig_en_brute": "1",
    "sig_en_badport": "1",
    "capture_interface": "",
    "capture_filter": "ip",
    "sim_scenario": "mixed",
    "sim_interval": "2",
}


def connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(path):
    """Crée les tables et les paramètres par défaut (idempotent)."""
    conn = connect(path)
    conn.executescript(SCHEMA)
    for k, v in DEFAULT_SETTINGS.items():
        conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v))
    conn.commit()
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def get_settings(conn):
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    data = dict(DEFAULT_SETTINGS)
    data.update({r["key"]: r["value"] for r in rows})
    return data


def set_setting(conn, key, value):
    conn.execute("INSERT INTO settings(key, value) VALUES (?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def upsert_admin(conn, username, password):
    import time
    pw_hash = generate_password_hash(password)
    row = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    if row:
        conn.execute("UPDATE users SET password_hash=? WHERE id=?", (pw_hash, row["id"]))
    else:
        conn.execute("INSERT INTO users(username, password_hash, created_at) VALUES (?,?,?)",
                     (username, pw_hash, time.time()))
    conn.commit()


def verify_user(conn, username, password):
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if row and check_password_hash(row["password_hash"], password):
        return row
    return None


def save_metrics(conn, name, metrics):
    import time
    conn.execute("INSERT INTO model_metrics(name, trained_at, metrics_json) VALUES (?,?,?) "
                 "ON CONFLICT(name) DO UPDATE SET trained_at=excluded.trained_at, "
                 "metrics_json=excluded.metrics_json", (name, time.time(), json.dumps(metrics)))
    conn.commit()


def load_metrics(conn):
    out = {}
    for r in conn.execute("SELECT * FROM model_metrics"):
        m = json.loads(r["metrics_json"])
        m["trained_at"] = r["trained_at"]
        out[r["name"]] = m
    return out

import io
import time

from nids.traffic_gen import LabTrafficGenerator


def attack_flows(n_ports=40):
    now = time.time()
    return [{"src_ip": "203.0.113.50", "dst_ip": "10.0.0.5", "src_port": 40000 + i, "dst_port": 1000 + i, "proto": "tcp",
             "duration": 0.001, "fwd_packets": 1, "bwd_packets": 0, "fwd_bytes": 44, "bwd_bytes": 0, "syn_count": 1,
             "rst_count": 0, "ts": now + i * 0.05} for i in range(n_ports)]


# ---------------- authentification
def test_pages_and_api_require_login(anon):
    assert anon.get("/").status_code == 302
    for page in ("/live", "/traffic", "/intrusion", "/alerts", "/models", "/performance", "/history", "/settings", "/about"):
        assert anon.get(page).status_code == 302
    for url in ("/api/dashboard", "/api/flows", "/api/alerts", "/api/models", "/api/settings", "/api/live"):
        assert anon.get(url).status_code == 401
    assert anon.get("/api/health").status_code == 200


def test_login_wrong_password_and_lockout(anon):
    import re
    token = re.search(r'name="csrf_token" value="([^"]+)"', anon.get("/login").get_data(as_text=True)).group(1)
    for _ in range(5):
        r = anon.post("/login", data={"username": "admin", "password": "mauvais", "csrf_token": token})
        assert r.status_code == 401
    r = anon.post("/login", data={"username": "admin", "password": "TestPass!2026", "csrf_token": token})
    assert r.status_code == 401 and "Trop de tentatives" in r.get_data(as_text=True)


def test_login_requires_csrf(anon):
    r = anon.post("/login", data={"username": "admin", "password": "TestPass!2026"})
    assert r.status_code == 401


def test_api_post_requires_csrf(client):
    assert client.post("/api/monitor/stop", json={}).status_code == 403
    assert client.post_json("/api/monitor/stop").status_code == 200


def test_security_headers_and_open_redirect(client, anon):
    r = client.get("/api/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff" and "script-src 'self'" in r.headers["Content-Security-Policy"]
    import re
    token = re.search(r'name="csrf_token" value="([^"]+)"', anon.get("/login?next=//evil.com").get_data(as_text=True)).group(1)
    r = anon.post("/login?next=//evil.com", data={"username": "admin", "password": "TestPass!2026", "csrf_token": token})
    assert r.status_code == 302 and "evil.com" not in r.headers["Location"]


def test_all_pages_render_when_logged_in(client):
    for page in ("/", "/live", "/traffic", "/intrusion", "/alerts", "/models", "/performance", "/history", "/settings", "/about"):
        r = client.get(page)
        assert r.status_code == 200 and "NIDS" in r.get_data(as_text=True), page
    assert client.get("/nimportequoi").status_code == 404
    assert client.get("/api/nimportequoi").get_json()["error"]


# ---------------- pipeline / flux / alertes
def test_analyze_creates_flows_and_alert(client):
    r = client.post_json("/api/flows/analyze", {"flows": attack_flows()})
    d = r.get_json()
    assert r.status_code == 200 and d["flows"] == 40 and d["attacks"] > 20 and d["alerts_created"] >= 1
    alerts = client.get("/api/alerts").get_json()
    assert alerts["total"] >= 1 and alerts["items"][0]["label"] == "portscan"
    flows = client.get("/api/flows?label=portscan").get_json()
    assert flows["total"] > 20


def test_analyze_validation(client):
    assert client.post_json("/api/flows/analyze", {"flows": []}).status_code == 400
    assert client.post_json("/api/flows/analyze", {"nope": 1}).status_code == 400
    bad = client.post_json("/api/flows/analyze", {"flows": [{"src_ip": "x"}]})
    assert bad.status_code == 400 and bad.get_json()["invalid"] == 1
    mixed = client.post_json("/api/flows/analyze", {"flows": attack_flows(3) + [{"src_ip": "bad"}]}).get_json()
    assert mixed["flows"] == 3 and mixed["invalid"] == 1


def test_csv_upload_and_template(client):
    tpl = client.get("/api/flows/template.csv").get_data(as_text=True)
    r = client.post("/api/flows/upload", data={"file": (io.BytesIO(tpl.encode()), "f.csv")}, headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 200 and r.get_json()["flows"] == 2
    bad = client.post("/api/flows/upload", data={"file": (io.BytesIO(b"a,b\n1,2\n"), "f.csv")}, headers={"X-CSRF-Token": client.csrf})
    assert bad.status_code == 400 and "Colonnes manquantes" in bad.get_json()["error"]
    txt = client.post("/api/flows/upload", data={"file": (io.BytesIO(b"x"), "f.txt")}, headers={"X-CSRF-Token": client.csrf})
    assert txt.status_code == 400


def test_dashboard_traffic_intrusion_shapes(client):
    flows = LabTrafficGenerator(1).history(time.time(), 1)
    for batch in list(flows)[-3:]:
        client.post_json("/api/flows/analyze", {"flows": [{k: v for k, v in f.items() if k != "true_label"} for f in batch[:300]]})
    d = client.get("/api/dashboard?range=24h").get_json()
    assert d["cards"]["flows"] > 0 and len(d["timeline"]["t"]) == len(d["timeline"]["normal"]) == 48
    assert d["risk"]["level"] in ("low", "medium", "high", "critical") and d["models_ready"] is False  # métriques jamais sauvées en test
    t = client.get("/api/traffic?range=24h").get_json()
    assert t["totals"]["n"] > 0 and t["protocols"] and t["top_talkers"]
    i = client.get("/api/intrusion?range=24h").get_json()
    assert len(i["rules"]) == 4 and set(i["agreement"]) == {"both_", "sig_only", "ml_only", "neither"}
    assert client.get("/api/dashboard?range=bidon").get_json()["range"] == "1h"


def test_history_filters_pagination_export(client):
    client.post_json("/api/flows/analyze", {"flows": attack_flows(30)})
    d = client.get("/api/flows?per_page=10&page=2&attacks=1").get_json()
    assert d["per_page"] == 10 and d["page"] == 2 and d["total"] >= 20
    assert client.get("/api/flows?q=203.0.113").get_json()["total"] == 30
    assert client.get("/api/flows?q='; DROP TABLE flows;--").get_json()["total"] == 0  # pas d'injection SQL
    assert client.get("/api/flows").status_code == 200
    csv = client.get("/api/flows/export.csv?label=portscan")
    assert csv.mimetype == "text/csv" and "src_ip" in csv.get_data(as_text=True)


def test_alert_status_workflow(client):
    client.post_json("/api/flows/analyze", {"flows": attack_flows()})
    aid = client.get("/api/alerts").get_json()["items"][0]["id"]
    assert client.post_json(f"/api/alerts/{aid}/status", {"status": "acknowledged"}).status_code == 200
    assert client.get("/api/alerts?status=acknowledged").get_json()["total"] == 1
    assert client.post_json(f"/api/alerts/{aid}/status", {"status": "bidon"}).status_code == 400
    assert client.post_json("/api/alerts/99999/status", {"status": "resolved"}).status_code == 404
    assert client.post_json("/api/alerts/bulk", {"ids": [aid], "status": "false_positive"}).get_json()["updated"] == 1
    assert client.post_json("/api/alerts/bulk", {"ids": ["x"], "status": "resolved"}).status_code == 400


def test_alert_merging_same_source(client):
    client.post_json("/api/flows/analyze", {"flows": attack_flows(30)})
    client.post_json("/api/flows/analyze", {"flows": attack_flows(30)})
    assert client.get("/api/alerts?label=portscan").get_json()["total"] == 1


# ---------------- ML
def test_models_endpoints(client):
    m = client.get("/api/models").get_json()
    assert [x["name"] for x in m["models"]] == ["random_forest", "decision_tree", "isolation_forest"] and all(x["loaded"] for x in m["models"])
    assert client.post_json("/api/models/active", {"name": "decision_tree"}).get_json()["active"] == "decision_tree"
    assert client.post_json("/api/models/active", {"name": "xx"}).status_code == 400
    flow = dict(attack_flows(1)[0], src_conn_count=60, src_distinct_ports=58, dst_conn_count=70)
    p = client.post_json("/api/models/predict", flow).get_json()
    assert p["signature"]["label"] == "portscan" and p["models"]["random_forest"]["label"] == "portscan"
    assert client.post_json("/api/models/predict", {"src_ip": "x"}).status_code == 400


def test_training_job(client, app):
    assert client.post_json("/api/models/train", {"n_flows": 10}).status_code == 400
    assert client.post_json("/api/models/train", {"n_flows": 3000, "seed": 3}).status_code == 202
    for _ in range(120):
        j = client.get("/api/jobs/train").get_json()
        if j["state"] != "running":
            break
        time.sleep(0.5)
    assert j["state"] == "done"
    perf = client.get("/api/models/performance").get_json()
    assert {m["name"] for m in perf["models"]} == {"random_forest", "decision_tree", "isolation_forest", "signature"}
    b = perf["models"][0]["binary"]
    assert 0 <= b["accuracy"] <= 1 and len(b["confusion"]) == 2
    assert client.get("/api/dashboard").get_json()["models_ready"] is True


# ---------------- surveillance
def test_monitor_simulation_cycle(client):
    assert client.post_json("/api/monitor/start", {"mode": "bidon"}).status_code == 400
    s = client.post_json("/api/monitor/start", {"mode": "simulation", "scenario": "portscan"}).get_json()
    assert s["running"] is True
    time.sleep(4.5)
    live = client.get("/api/live").get_json()
    assert live["monitor"]["flows"] > 0 and len(live["items"]) > 0
    assert client.post_json("/api/monitor/stop").get_json()["running"] is False
    assert client.get("/api/flows?source=simulation").get_json()["total"] > 0


def test_capture_requires_authorization(client):
    r = client.post_json("/api/monitor/start", {"mode": "capture"})
    assert r.status_code == 403 and "autorisé" in r.get_json()["error"]


# ---------------- paramètres / données
def test_settings_validation(client):
    ok = client.post_json("/api/settings", {"sig_dos_conn": 200, "sig_en_brute": "0"})
    assert ok.status_code == 200 and ok.get_json()["settings"]["sig_dos_conn"] == "200"
    for bad in ({"sig_dos_conn": 1}, {"sig_dos_conn": "abc"}, {"inconnu": 1}, {"sig_en_dos": "2"},
                {"active_model": "nope"}, {"capture_filter": "ip; rm -rf /"}, {"sim_scenario": "x"}):
        assert client.post_json("/api/settings", bad).status_code == 400, bad


def test_password_change(client, app):
    assert client.post_json("/api/settings/password", {"current": "faux", "new": "NouveauMdp!2026"}).status_code == 403
    assert client.post_json("/api/settings/password", {"current": "TestPass!2026", "new": "court"}).status_code == 400
    assert client.post_json("/api/settings/password", {"current": "TestPass!2026", "new": "NouveauMdp!2026"}).status_code == 200
    from nids.db import connect, verify_user
    assert verify_user(connect(app.config["DATABASE_PATH"]), "admin", "NouveauMdp!2026")


def test_purge_requires_confirmation(client):
    client.post_json("/api/flows/analyze", {"flows": attack_flows(5)})
    assert client.post_json("/api/data/purge", {"scope": "all"}).status_code == 400
    assert client.post_json("/api/data/purge", {"scope": "all", "confirm": True}).status_code == 200
    assert client.get("/api/flows").get_json()["total"] == 0


def test_demo_history_job(client):
    assert client.post_json("/api/data/demo-history", {"days": 99}).status_code == 400
    assert client.post_json("/api/data/demo-history", {"days": 1}).status_code == 202
    for _ in range(120):
        j = client.get("/api/jobs/history").get_json()
        if j["state"] != "running":
            break
        time.sleep(0.5)
    assert j["state"] == "done" and client.get("/api/flows").get_json()["total"] > 1000


def test_logout(client):
    r = client.post("/logout", data={"csrf_token": client.csrf})
    assert r.status_code == 302 and client.get("/api/dashboard").status_code == 401

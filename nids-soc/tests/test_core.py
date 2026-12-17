import pytest
from nids.detector import decide
from nids.features import ValidationError, WindowAggregator, to_frame, validate_flow
from nids.ml import ModelRegistry
from nids.signatures import SignatureEngine
from nids.db import DEFAULT_SETTINGS
from nids.traffic_gen import LabTrafficGenerator

GOOD = {"src_ip": "192.168.1.5", "dst_ip": "10.0.0.5", "src_port": 4000, "dst_port": 443, "proto": "tcp",
        "duration": 1.2, "fwd_packets": 5, "bwd_packets": 6, "fwd_bytes": 500, "bwd_bytes": 4000, "syn_count": 1, "rst_count": 0}


def test_validate_flow_ok():
    f = validate_flow(GOOD)
    assert f["proto"] == "tcp" and f["dst_port"] == 443


@pytest.mark.parametrize("patch", [{"src_ip": "999.1.1.1"}, {"proto": "sctp"}, {"dst_port": 70000}, {"fwd_bytes": -1},
                                   {"duration": -3}, {"fwd_packets": 0, "bwd_packets": 0}, {"dst_port": "abc"}])
def test_validate_flow_rejects(patch):
    with pytest.raises(ValidationError):
        validate_flow({**GOOD, **patch})


def test_window_aggregator_counts_and_expiry():
    flows = [dict(GOOD, ts=100.0 + i * 0.1, dst_port=1000 + i) for i in range(20)]
    WindowAggregator(10).process(flows)
    assert flows[-1]["src_conn_count"] == 20 and flows[-1]["src_distinct_ports"] == 20
    late = [dict(GOOD, ts=200.0)]
    agg = WindowAggregator(10); agg.process(flows); agg.process(late)
    assert late[0]["src_conn_count"] == 1  # anciens flux sortis de la fenêtre


def test_signature_detects_scan_and_not_web():
    gen = LabTrafficGenerator(5)
    scan = gen.portscan(0.0, slow=False)
    web = gen.normal(40, 0.0, 400)
    WindowAggregator(10).process(scan); WindowAggregator(10).process(web)
    eng = SignatureEngine(DEFAULT_SETTINGS)
    lab, _ = eng.apply(to_frame(scan))
    assert (lab == "portscan").mean() > 0.6
    lab, _ = eng.apply(to_frame(web))
    assert (lab != "normal").sum() == 0


def test_signature_rule_can_be_disabled():
    gen = LabTrafficGenerator(5)
    scan = gen.portscan(0.0, slow=False); WindowAggregator(10).process(scan)
    eng = SignatureEngine({**DEFAULT_SETTINGS, "sig_en_portscan": "0"})
    lab, _ = eng.apply(to_frame(scan))
    assert "portscan" not in set(lab)


def test_massive_scan_is_not_labeled_dos_by_signature():
    """300 ports en 3 s, sans réponse : dépasse les seuils DoS, mais c'est un scan (ports distincts nombreux)."""
    scan = [dict(GOOD, ts=100 + i * 0.01, dst_port=1000 + i, fwd_packets=1, bwd_packets=0, fwd_bytes=44, bwd_bytes=0,
                 duration=0.001) for i in range(300)]
    WindowAggregator(10).process(scan)
    lab, rules = SignatureEngine(DEFAULT_SETTINGS).apply(to_frame(scan))
    assert scan[-1]["dst_conn_count"] >= 120 and set(lab[200:]) == {"portscan"}
    assert "dos" not in set(lab)


def test_syn_flood_from_one_service_is_dos():
    flood = [dict(GOOD, ts=100 + i * 0.01, src_ip=f"11.0.{i // 250}.{i % 250 + 1}", dst_port=80, fwd_packets=1,
                  bwd_packets=0, fwd_bytes=44, bwd_bytes=0, duration=0.0) for i in range(400)]
    WindowAggregator(10).process(flood)
    lab, _ = SignatureEngine(DEFAULT_SETTINGS).apply(to_frame(flood))
    assert (lab[150:] == "dos").all()


def test_decide_priority_and_risk():
    import numpy as np
    sig = np.array(["dos", "normal", "normal", "portscan"], dtype=object)
    ml = np.array(["dos", "portscan", "normal", "normal"], dtype=object)
    final, det, risk = decide(sig, ml, np.array([.9, .9, .1, .5]))
    assert list(final) == ["dos", "portscan", "normal", "portscan"]
    assert list(det) == ["signature+ml", "ml", "", "signature"]
    assert risk[0] == "critical" and risk[1] == "medium" and risk[2] == "low"


def test_models_load_and_predict(trained_dir):
    reg = ModelRegistry(trained_dir); reg.reload()
    assert set(reg.available()) == {"random_forest", "decision_tree", "isolation_forest"}
    df = LabTrafficGenerator(3).build_dataset(1500)
    for name in reg.available():
        labels, conf = reg.predict(name, df)
        assert len(labels) == len(df) and ((conf >= 0) & (conf <= 1)).all()
    labels, _ = reg.predict("random_forest", df)
    assert (labels == df["true_label"].to_numpy()).mean() > 0.9


def test_training_is_reproducible(tmp_path):
    from nids.ml import train_all
    a = train_all(tmp_path / "a", DEFAULT_SETTINGS, 2500, seed=7)
    b = train_all(tmp_path / "b", DEFAULT_SETTINGS, 2500, seed=7)
    for m in ("random_forest", "decision_tree", "isolation_forest", "signature"):
        assert a["models"][m]["binary"]["confusion"] == b["models"][m]["binary"]["confusion"]


def test_flow_table_builds_flows_from_scapy_packets():
    from scapy.all import IP, TCP
    from nids.capture import FlowTable
    t = FlowTable()
    syn = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=5555, dport=80, flags="S")
    syn_ack = IP(src="2.2.2.2", dst="1.1.1.1") / TCP(sport=80, dport=5555, flags="SA")
    t.add_packet(syn, ts=10.0); t.add_packet(syn_ack, ts=10.2)
    flows = t.flush(force=True)
    assert len(flows) == 1
    f = flows[0]
    assert f["fwd_packets"] == 1 and f["bwd_packets"] == 1 and f["syn_count"] == 1 and abs(f["duration"] - 0.2) < 1e-6


def test_live_batch_never_in_the_future_and_attack_streams_over_time():
    gen, now, total_scan = LabTrafficGenerator(11), 1_000_000.0, 0
    for k in range(40):
        t = now + k * 2.0
        batch = gen.live_batch(t, 2.0, "portscan")
        assert all(f["ts"] <= t + 1e-6 for f in batch)
        total_scan += sum(f["true_label"] == "portscan" for f in batch)
    assert total_scan > 0

import random

from netsentinel.detection.engine import Detection, DetectionEngine, Thresholds
from netsentinel import simulate as sim

T0 = 1_800_000_000.0


def run(events, engine=None, batch=200):
    e = engine or DetectionEngine(ml_enabled=False)
    out = []
    for i in range(0, len(events), batch):
        out += e.process(events[i:i + batch])
    out += e._eval_dirty()          # what the agent's idle tick does after a burst
    return out, e


def names(dets):
    return {d.detector for d in dets}


def test_port_scan_detected_and_scored():
    rng = random.Random(1)
    d, _ = run(sim.syn_scan(rng, T0, "10.0.0.5", "10.0.0.9", 100, 200).sorted_events())
    ps = [x for x in d if x.detector == "port_scan"]
    assert ps and ps[-1].src_ip == "10.0.0.5" and ps[-1].dst_ip == "10.0.0.9"
    assert 0.5 <= ps[-1].score <= 1.0
    assert ps[-1].details["distinct_ports"] >= 15 and ps[-1].event_ids


def test_bigger_scan_scores_higher():
    rng = random.Random(1)
    small, _ = run(sim.syn_scan(rng, T0, "10.0.0.5", "10.0.0.9", 20, 200).sorted_events())
    big, _ = run(sim.syn_scan(rng, T0, "10.0.0.5", "10.0.0.9", 500, 200).sorted_events())
    assert max(x.score for x in big) > max(x.score for x in small)


def test_below_threshold_is_not_flagged():
    rng = random.Random(1)
    d, _ = run(sim.syn_scan(rng, T0, "10.0.0.5", "10.0.0.9", 10, 5).sorted_events())
    assert not d


def test_stealth_scan_flags_detected():
    rng = random.Random(1)
    for flags in ("F", "", "FPU"):
        d, _ = run(sim.syn_scan(rng, T0, "10.0.0.5", "10.0.0.9", 60, 100, flags=flags).sorted_events())
        assert "port_scan" in names(d), flags


def test_udp_scan_detected():
    rng = random.Random(1)
    d, _ = run(sim.udp_scan(rng, T0, "10.0.0.5", "10.0.0.9", 60, 100).sorted_events())
    assert "port_scan" in names(d)


def test_slow_scan_caught_by_long_window_but_not_very_slow():
    rng = random.Random(1)
    d, _ = run(sim.slow_scan(rng, T0, "10.0.0.5", "10.0.0.9", 1.0, 150).sorted_events())
    assert any(x.detector == "port_scan" and x.details["kind"] == "slow" for x in d)
    d, _ = run(sim.slow_scan(rng, T0, "10.0.0.5", "10.0.0.9", 6.0, 40).sorted_events())
    assert not d          # documented blind spot: too slow for the configured windows


def test_host_ping_and_arp_sweeps():
    rng = random.Random(1)
    assert "host_sweep" in names(run(sim.host_sweep(rng, T0, "10.0.0.5", "192.168.1", 40, 50).sorted_events())[0])
    d, _ = run(sim.ping_sweep(rng, T0, "10.0.0.5", "192.168.1", 40, 50).sorted_events())
    assert any(x.category == "Host Sweep" for x in d)
    d, _ = run(sim.arp_scan(rng, T0, "10.0.0.5", "192.168.1", 40, 50).sorted_events())
    assert any(x.category == "ARP Scan" for x in d)


def test_syn_flood_and_udp_flood():
    rng = random.Random(1)
    d, _ = run(sim.syn_flood(rng, T0, "10.0.0.5", "10.0.0.9", 400, 10).sorted_events())
    assert "conn_rate" in names(d)
    d, _ = run(sim.udp_flood(rng, T0, "10.0.0.5", "10.0.0.9", 1500, 8).sorted_events())
    assert "volume" in names(d)


def test_normal_traffic_is_not_flagged():
    rng = random.Random(2)
    for gen in (lambda: sim.benign_browsing(rng, T0, "192.168.1.100", 120),
                lambda: sim.benign_download(rng, T0, "192.168.1.100", "151.101.1.69", 30, 450),
                lambda: sim.benign_streaming_udp(rng, T0, "192.168.1.100", "172.217.1.1", 30, 350),
                lambda: sim.benign_p2p(rng, T0, "192.168.1.100", 100),
                lambda: sim.benign_lan(rng, T0, "192.168.1.100", 120),
                lambda: sim.benign_retry_loop(rng, T0, "192.168.1.100", 40)):
        d, _ = run(gen().sorted_events())
        assert not d, d[0].as_dict() if d else None


def test_multicast_and_broadcast_targets_are_ignored():
    ev = [sim._ev(T0 + i * 0.01, "10.0.0.5", f"239.255.{i // 250}.{i % 250}", 1900, proto="UDP") for i in range(100)]
    assert not run(ev)[0]


def test_duplicate_detections_are_suppressed_within_cooldown():
    rng = random.Random(1)
    ev = sim.syn_scan(rng, T0, "10.0.0.5", "10.0.0.9", 400, 400).sorted_events()
    d, _ = run(ev, batch=20)                      # 40 small batches over ~1 s
    ps = [x for x in d if x.detector == "port_scan"]
    assert 1 <= len(ps) <= 6                      # only score escalations (+0.1 steps) are re-emitted
    scores = [x.score for x in ps]
    assert scores == sorted(scores)


def test_isolation_forest_learns_baseline_and_flags_outlier():
    eng = DetectionEngine(ml_enabled=True, ml_min_windows=10**9, contamination=0.01)
    run(sim.training_events(), engine=eng)
    eng.flush()
    assert eng.status()["clean_windows_collected"] > 100
    eng.train(eng._clean)
    assert eng.model is not None
    rng = random.Random(7)
    normal = sim.benign_browsing(rng, T0, "192.168.2.200", 120).sorted_events()
    eng2 = DetectionEngine(ml_enabled=True)
    eng2.model = eng.model
    d, _ = run(normal, engine=eng2)
    d += eng2.flush()
    assert len([x for x in d if x.detector == "isolation_forest"]) <= 2
    # a wildly different traffic profile is an outlier for the real trained model ...
    import math
    from netsentinel.detection.engine import ML_MARGIN
    extreme = [math.log1p(50000), math.log1p(5e7), math.log1p(500), math.log1p(5000), 1.0, 1000.0, 0.0, 0.0]
    typical = eng.model.decision_function([[math.log1p(60), math.log1p(40000), math.log1p(3), math.log1p(2), 0.05, 650.0, 0.1, 0.0]])
    assert eng.model.decision_function([extreme])[0] < ML_MARGIN < typical[0]


def test_ml_detection_is_emitted_and_capped_below_high():
    class Strange:                                   # stand-in model: everything looks very anomalous
        def decision_function(self, X):
            return [-0.3] * len(X)
    rng = random.Random(7)
    eng = DetectionEngine(ml_enabled=True)
    eng.model = Strange()
    d, _ = run(sim.syn_flood(rng, T0, "10.0.0.5", "10.0.0.9", 80, 30, port=80).sorted_events(), engine=eng)
    d += eng.flush()
    ml = [x for x in d if x.detector == "isolation_forest"]
    assert ml and all(x.score == 0.6 and x.category == "Behavioral Anomaly (ML)" for x in ml)   # ML alone never reaches High


def test_model_roundtrip(tmp_path):
    eng = DetectionEngine(ml_enabled=True, ml_min_windows=10**9)
    run(sim.training_events(clients=4), engine=eng)
    eng.flush()
    eng.train(eng._clean)
    p = str(tmp_path / "m.joblib")
    eng.save(p)
    e2 = DetectionEngine()
    assert e2.load(p) and e2.model is not None
    assert not DetectionEngine().load(str(tmp_path / "missing.joblib"))


def test_auto_training_when_enough_clean_windows():
    eng = DetectionEngine(ml_enabled=True, ml_min_windows=50)
    run(sim.training_events(clients=8), engine=eng)
    eng.flush()
    assert eng.model is not None and eng.model_info["trained_on_windows"] >= 50


def test_thresholds_are_runtime_adjustable():
    rng = random.Random(1)
    ev = sim.syn_scan(rng, T0, "10.0.0.5", "10.0.0.9", 25, 100).sorted_events()
    assert run(ev, DetectionEngine(Thresholds(portscan_ports=15), ml_enabled=False))[0]
    assert not run(ev, DetectionEngine(Thresholds(portscan_ports=200, slow_portscan_ports=500), ml_enabled=False))[0]

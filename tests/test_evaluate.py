import random

from netsentinel import simulate as sim
from netsentinel.tools import evaluate as ev


def test_metric_formulas_with_known_numbers():
    m = ev.rates(tp=8, fp=2, fn=2, tn=88)
    assert m["precision"] == 0.8 and m["recall"] == 0.8 and m["f1"] == 0.8 and m["fpr"] == round(2 / 90, 4)
    z = ev.rates(0, 0, 0, 0)                       # no division by zero; undefined metrics are None, not invented
    assert z["precision"] is None and z["recall"] is None and z["fpr"] is None
    assert ev.rates(0, 3, 5, 10)["f1"] == 0.0


def test_synthetic_evaluation_is_internally_consistent():
    r = ev.run_synthetic(seed=3, n_benign=7, n_attack=10, ml=False)
    m = r["rules_only"]
    assert m["tp"] + m["fn"] == r["positives"] == 10
    assert m["tp"] + m["fp"] + m["fn"] + m["tn"] == r["units"]
    assert "SIMULATED" in r["note"] and r["kind"] == "synthetic-simulation"
    assert 0.0 <= m["recall"] <= 1.0 and m["fpr"] == 0.0           # benign scenarios must not alert
    assert set(r["recall_by_attack_type"])


def test_evaluation_is_deterministic():
    a = ev.run_synthetic(seed=3, n_benign=7, n_attack=10, ml=False)
    b = ev.run_synthetic(seed=3, n_benign=7, n_attack=10, ml=False)
    a.pop("generated_at"); b.pop("generated_at")
    assert a == b


def test_db_mode_uses_operator_supplied_ground_truth(db, settings):
    rng = random.Random(1)
    evs = sim.benign_browsing(rng, 1_800_000_000.0, "192.168.1.100", 60).events + \
        sim.syn_scan(rng, 1_800_000_010.0, "10.9.9.9", "192.168.1.20", 200, 300).events
    db.insert_events(evs)
    r = ev.run_db(settings.db_path, {"10.9.9.9"})
    m = r["rules_only"]
    assert r["kind"] == "operator-labelled-capture" and m["tp"] == 1 and m["fn"] == 0 and m["fp"] == 0
    wrong = ev.run_db(settings.db_path, {"192.168.1.100"})          # wrong labels => the tool reports it honestly
    assert wrong["rules_only"]["tp"] == 0 and wrong["rules_only"]["fp"] >= 1

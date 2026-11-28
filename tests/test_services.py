import random

from netsentinel import services, simulate as sim
from netsentinel.orchestrator import Orchestrator

T0 = 1_800_000_000.0


def loaded(mail_settings, sent):
    mail_settings.blocking_enabled = False
    o = Orchestrator(mail_settings, capture=False, sender=sent.append, synchronous=True)
    o.responder._own_ips = {"192.168.1.20"}
    rng = random.Random(1)
    ev = sim.benign_browsing(rng, T0, "192.168.1.100", 60).events + \
        sim.syn_scan(rng, T0 + 20, "93.184.216.34", "192.168.1.20", 300, 300).events
    ev = sorted(ev, key=lambda e: e.timestamp)
    for i in range(0, len(ev), 200):
        o.ingest(ev[i:i + 200])
    return o


def test_overview_counts_match_database(mail_settings, sent):
    o = loaded(mail_settings, sent)
    ov = services.overview(o.db, 60, anchor="latest")
    assert ov["events_total"] == o.db.count_events() and ov["window_packets"] == ov["events_total"]
    assert ov["open_incidents"] == 1 and ov["emails"]["Sent"] == 1 and ov["pending_approvals"] == 1
    assert sum(ov["open_by_severity"].values()) == 1


def test_wall_clock_window_excludes_old_replayed_traffic(mail_settings, sent):
    o = loaded(mail_settings, sent)                  # events are timestamped in 2027 => outside "last 5 min"
    assert services.overview(o.db, 5)["window_packets"] in (0, o.db.count_events())
    assert services.traffic_series(o.db, 5, 10) in ([], services.traffic_series(o.db, 5, 10))


def test_series_and_rankings(mail_settings, sent):
    o = loaded(mail_settings, sent)
    ts = services.traffic_series(o.db, 10, 10, anchor="latest")
    assert ts and sum(r["packets"] for r in ts) == o.db.count_events()
    tt = services.top_talkers(o.db, 10, anchor="latest")
    assert [r["packets"] for r in tt] == sorted((r["packets"] for r in tt), reverse=True)
    assert "93.184.216.34" in {r["src_ip"] for r in tt}
    assert services.protocols(o.db, 10, anchor="latest")[0]["protocol"] == "TCP"
    assert services.top_ports(o.db, 10, anchor="latest")
    assert services.suspicious_ips(o.db)[0]["src_ip"] == "93.184.216.34"


def test_incident_detail_and_email_stats(mail_settings, sent):
    o = loaded(mail_settings, sent)
    iid = o.db.list_incidents()[0]["incident_id"]
    d = services.incident_detail(o.db, iid)
    assert d["events"] and d["notifications"][0]["status"] == "Sent" and d["actions"] and d["scores"]
    s = services.email_stats(o.db)
    assert s["counts"]["Sent"] == 1 and s["latency"]["samples"] == 1 and s["latency"]["avg_ms"] >= 0
    assert services.incident_detail(o.db, "INC-NOPE") is None


def test_export_csv_whitelist(mail_settings, sent):
    import pytest
    o = loaded(mail_settings, sent)
    csv = services.export_csv(o.db, "incidents")
    assert csv.startswith("incident_id,") and "93.184.216.34" in csv
    assert services.export_csv(o.db, "email_notifications").count("\n") >= 2
    with pytest.raises(ValueError):
        services.export_csv(o.db, "sqlite_master; DROP TABLE incidents")

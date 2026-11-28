import random

import pytest

from netsentinel import simulate as sim
from netsentinel.orchestrator import Orchestrator, validate_setting

T0 = 1_800_000_000.0


def make(mail_settings, sent, ran=None, enabled=False):
    mail_settings.blocking_enabled = enabled
    mail_settings.protected_ips = ["127.0.0.1"]
    o = Orchestrator(mail_settings, capture=False, sender=sent.append, runner=(ran.append if ran is not None else None),
                     synchronous=True)
    o.responder._own_ips = {"192.168.1.20"}
    return o


def test_full_workflow_traffic_to_email_to_response(mail_settings, sent):
    o = make(mail_settings, sent)
    rng = random.Random(5)
    normal = sim.benign_browsing(rng, T0, "192.168.1.100", 60).sorted_events()
    o.ingest(normal)
    assert o.db.list_incidents() == [] and sent == []                 # normal traffic: no alert
    scan = sim.syn_scan(rng, T0 + 70, "93.184.216.34", "192.168.1.20", 1000, 500).sorted_events()
    for i in range(0, len(scan), 200):
        o.ingest(scan[i:i + 200])
    incs = o.db.list_incidents()
    assert len(incs) == 1 and incs[0]["severity"] in ("High", "Critical")
    assert len(sent) == 1                                              # exactly one alert despite many detections
    assert incs[0]["incident_id"] in sent[0]["Subject"]
    notif = o.db.list_notifications()
    assert [n["status"] for n in notif] == ["Sent"] and notif[0]["latency_ms"] is not None   # no duplicate rows
    act = [a for a in o.db.list_actions() if a["action_type"] == "BlockIP"]
    assert act and act[0]["status"] == "PendingApproval"              # recommendation only
    r = o.responder.approve(act[0]["action_id"], "admin")
    assert r["ok"] and r["executed"] is False                          # blocking disabled => dry-run
    kinds = {a["agent"] for a in o.db.recent_activities(500)}
    assert {"threat_detection", "investigation", "email_alert", "response"} <= kinds


def test_threaded_pipeline_end_to_end(mail_settings, sent):
    import time
    mail_settings.blocking_enabled = False
    o = Orchestrator(mail_settings, capture=False, sender=sent.append)
    o.start()
    try:
        rng = random.Random(6)
        scan = sim.syn_scan(rng, T0, "93.184.216.34", "192.168.1.20", 600, 500).sorted_events()
        for i in range(0, len(scan), 200):
            o.ingest(scan[i:i + 200])
        for _ in range(100):
            if sent:
                break
            time.sleep(0.1)
        assert len(sent) == 1 and o.db.list_incidents()
        st = o.status()
        assert st["agents"]["threat_detection"]["running"] and st["agents"]["email_alert"]["sent"] == 1
    finally:
        o.stop()
    assert not o.status()["started"]


def test_runtime_settings_validation_and_persistence(mail_settings, sent):
    o = make(mail_settings, sent)
    v = o.update_settings({"portscan_ports": 40, "alert_min_severity": "Critical", "blocking_enabled": "true"})
    assert v["portscan_ports"] == 40 and o.detector.engine.th.portscan_ports == 40 and v["blocking_enabled"] is True
    for bad in ({"portscan_ports": 0}, {"alert_min_severity": "Huge"}, {"admin_email": "nope"},
                {"smtp_password": "x"}, {"db_path": "/etc/passwd"}):
        with pytest.raises(ValueError):
            o.update_settings(bad)
    o2 = Orchestrator(mail_settings, capture=False, synchronous=True)   # restart: overrides reload from SQLite
    assert o2.s.portscan_ports == 40
    assert any(a["action"] == "settings.updated" for a in o.db.recent_audit())
    assert "smtp_password" not in o.settings_view() and "app-password" not in str(o.settings_view())


def test_pcap_replay_through_real_scapy_capture_path(mail_settings, sent, tmp_path):
    scapy = pytest.importorskip("scapy.all")
    import time
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i in range(300):
        p = scapy.Ether() / IP(src="93.184.216.34", dst="192.168.1.20") / TCP(sport=40000, dport=1 + i, flags="S")
        p.time = T0 + i * 0.002
        pkts.append(p)
    pcap = str(tmp_path / "scan.pcap")
    scapy.wrpcap(pcap, pkts)
    o = Orchestrator(mail_settings, capture=False, replay=pcap, sender=sent.append)
    o.start()
    try:
        o.monitor.wait_offline(20)
        for _ in range(100):
            if sent:
                break
            time.sleep(0.1)
    finally:
        o.stop()
    assert o.db.count_events() == 300 and len(sent) == 1

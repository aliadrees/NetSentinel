import queue
import random

from netsentinel import simulate as sim
from netsentinel.agents.detector import ThreatDetectionAgent
from netsentinel.agents.investigator import InvestigationAgent, severity_for
from netsentinel.detection.engine import Detection
from netsentinel.schemas import utcnow_iso

T0 = 1_800_000_000.0


def pipeline(db, settings):
    det, inv = ThreatDetectionAgent(db, settings), InvestigationAgent(db, settings)
    det.subscribe(inv.investigate)
    return det, inv


def feed(db, det, events, batch=200):
    db.insert_events(events)
    for i in range(0, len(events), batch):
        det.handle_batch(events[i:i + batch])


def test_severity_bands():
    assert [severity_for(x) for x in (0.1, 0.4, 0.65, 0.85, 1.0)] == ["Low", "Medium", "High", "Critical", "Critical"]


def test_scan_becomes_incident_with_evidence_and_explanation(db, settings):
    det, inv = pipeline(db, settings)
    rng = random.Random(1)
    feed(db, det, sim.syn_scan(rng, T0, "93.184.216.34", "192.168.1.20", 1000, 500).sorted_events())
    incs = db.list_incidents()
    assert len(incs) == 1
    i = incs[0]
    assert i["severity"] in ("High", "Critical") and i["category"] == "TCP SYN Port Scan"
    assert i["src_ip"] == "93.184.216.34" and i["dst_ip"] == "192.168.1.20" and i["status"] == "Open"
    conf, susp = " ".join(i["confirmed_evidence"]), " ".join(i["suspected_indicators"])
    assert "SYN-ACK" in conf and "192.168.1.20:22" in conf          # open services genuinely observed
    assert "RST" in conf and "1000 distinct ports" in conf
    assert "public (external)" in conf
    assert "intent cannot be proven" in susp and "not inspected" in susp   # inference kept separate
    assert "Why it is suspicious" in i["summary"] and "approve" in i["recommendation"].lower()
    assert len(db.incident_events(i["incident_id"])) > 50                 # evidence rows linked


def test_repeated_activity_updates_same_incident_and_never_downgrades(db, settings):
    det, inv = pipeline(db, settings)
    rng = random.Random(1)
    feed(db, det, sim.syn_scan(rng, T0, "93.184.216.34", "192.168.1.20", 300, 300).sorted_events())
    first = db.list_incidents()[0]
    feed(db, det, sim.syn_scan(rng, T0 + 200, "93.184.216.34", "192.168.1.20", 20, 100).sorted_events())
    incs = db.list_incidents()
    assert len(incs) == 1
    assert incs[0]["incident_id"] == first["incident_id"]
    assert incs[0]["threat_score"] >= first["threat_score"]


def test_different_sources_get_different_incidents(db, settings):
    det, inv = pipeline(db, settings)
    rng = random.Random(1)
    feed(db, det, sim.syn_scan(rng, T0, "93.184.216.34", "192.168.1.20", 200, 300).sorted_events())
    feed(db, det, sim.syn_scan(rng, T0, "93.184.216.35", "192.168.1.20", 200, 300).sorted_events())
    assert {i["src_ip"] for i in db.list_incidents()} == {"93.184.216.34", "93.184.216.35"}


def test_multiple_detectors_are_correlated_into_one_incident(db, settings):
    det, inv = pipeline(db, settings)
    rng = random.Random(1)
    ev = sim.syn_scan(rng, T0, "93.184.216.34", "192.168.1.20", 150, 300).events \
        + sim.syn_flood(rng, T0 + 1, "93.184.216.34", "192.168.1.20", 200, 5).events
    feed(db, det, sorted(ev, key=lambda e: e.timestamp))
    incs = db.list_incidents()
    assert len(incs) == 1 and "+" in incs[0]["category"]
    assert "2 detector" in incs[0]["summary"] or "3 detector" in incs[0]["summary"]


def test_ml_only_anomaly_cannot_reach_high(db, settings):
    det, inv = pipeline(db, settings)
    d = Detection("198.51.100.4", None, "isolation_forest", "Behavioral Anomaly (ML)", 0.6,
                  {"decision_function": -0.2}, utcnow_iso(), utcnow_iso(), [])
    db.insert_threat_score(d.as_dict())
    inc = inv.investigate(d)
    assert inc["severity"] == "Medium"
    assert "statistical outlier" in " ".join(inc["suspected_indicators"])
    assert not any("outlier" in c for c in inc["confirmed_evidence"])


def test_weak_detection_creates_no_incident(db, settings):
    det, inv = pipeline(db, settings)
    d = Detection("198.51.100.4", None, "volume", "Traffic Volume Anomaly", 0.2, {}, utcnow_iso(), utcnow_iso(), [])
    assert inv.investigate(d) is None and db.list_incidents() == []


def test_activity_log_records_reasoning(db, settings):
    det, inv = pipeline(db, settings)
    rng = random.Random(1)
    feed(db, det, sim.syn_scan(rng, T0, "93.184.216.34", "192.168.1.20", 200, 300).sorted_events())
    acts = {a["action"] for a in db.recent_activities(100)}
    assert {"threat_detected", "investigation_started", "incident_created"} <= acts


def test_ip_classification():
    from netsentinel.agents.investigator import classify_ip
    assert classify_ip("192.168.1.5") == "private (internal)" and classify_ip("10.1.2.3") == "private (internal)"
    assert classify_ip("93.184.216.34") == "public (external)" and classify_ip("127.0.0.1") == "loopback"
    assert classify_ip("203.0.113.7") == "special-use / reserved" and classify_ip("nonsense") == "unknown"



def test_investigation_queue_overflow_is_counted(db, settings):
    inv = InvestigationAgent(db, settings)
    inv._q = queue.Queue(maxsize=1)
    det = Detection("198.51.100.4", None, "volume", "Traffic Volume Anomaly", 0.2,
                    {}, utcnow_iso(), utcnow_iso(), [])

    inv.handle(det)
    inv.handle(det)

    assert inv.snapshot()["dropped_queue"] == 1

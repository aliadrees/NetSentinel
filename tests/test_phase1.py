import sqlite3
import pytest
from scapy.all import Ether, wrpcap
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Raw

from netsentinel.agents.monitor import MonitoringAgent, parse_packet
from netsentinel.schemas import NetworkEvent


def stamp(p, t=1_700_000_000.0):
    p.time = t
    return p


# ---------- parser ----------
def test_parse_tcp_syn():
    p = stamp(Ether() / IP(src="10.0.0.5", dst="10.0.0.9", ttl=64) / TCP(sport=40000, dport=22, flags="S"))
    ev = parse_packet(p)
    assert (ev.src_ip, ev.dst_ip, ev.src_port, ev.dst_port) == ("10.0.0.5", "10.0.0.9", 40000, 22)
    assert ev.protocol == "TCP" and ev.tcp_flags == "S" and ev.ttl == 64
    assert ev.timestamp.startswith("2023-11-14")


def test_parse_udp_icmp_arp_ipv6():
    assert parse_packet(stamp(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=5353, dport=53))).protocol == "UDP"
    assert parse_packet(stamp(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / ICMP())).protocol == "ICMP"
    arp = parse_packet(stamp(Ether() / ARP(psrc="192.168.1.2", pdst="192.168.1.1")))
    assert arp.protocol == "ARP" and arp.dst_ip == "192.168.1.1"
    v6 = parse_packet(stamp(Ether() / IPv6(src="fe80::1", dst="fe80::2") / TCP(sport=1, dport=443, flags="S")))
    assert v6.protocol == "TCP" and v6.dst_port == 443


def test_payload_is_not_stored():
    p = stamp(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(dport=80) / Raw(b"SECRET-PASSWORD"))
    ev = parse_packet(p)
    assert "SECRET" not in ev.model_dump_json()
    assert ev.length == len(p)


def test_non_ip_ignored():
    assert parse_packet(stamp(Ether(type=0x88CC))) is None


# ---------- database ----------
def test_schema_has_all_tables(db):
    names = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"network_events", "threat_scores", "incidents", "incident_events", "agent_activities",
            "email_notifications", "response_actions", "audit_log", "system_settings"} <= names


def test_insert_and_duplicate_ignored(db):
    e = NetworkEvent(src_ip="1.1.1.1", dst_ip="2.2.2.2", protocol="TCP")
    db.insert_events([e])
    db.insert_events([e])
    assert db.count_events() == 1


def test_foreign_keys_and_severity_check(db):
    with pytest.raises(sqlite3.IntegrityError):  # FK: incident must exist
        db.execute("INSERT INTO email_notifications VALUES ('N1','NOPE','t',NULL,'a@b.c','s','Pending',NULL,NULL,NULL)")
    with pytest.raises(sqlite3.IntegrityError):  # CHECK: severity enum
        db.execute("INSERT INTO incidents(incident_id,created_at,updated_at,src_ip,category,severity,threat_score)"
                   " VALUES ('I1','t','t','1.1.1.1','x','Bogus',0.5)")


def test_settings_roundtrip_and_audit(db):
    db.set_setting("threshold", {"high": 0.7})
    db.set_setting("threshold", {"high": 0.8})
    assert db.get_setting("threshold") == {"high": 0.8}
    assert db.get_setting("missing", 5) == 5
    db.audit("admin", "test", "1.2.3.4", {"k": 1})
    assert db.query("SELECT COUNT(*) n FROM audit_log")[0]["n"] == 1


# ---------- agent end-to-end (pcap replay through the real capture path) ----------
def test_monitoring_agent_pcap_pipeline(tmp_path, settings, db):
    pkts = []
    for i in range(30):  # normal web-ish traffic
        pkts.append(stamp(Ether() / IP(src="10.0.0.5", dst="93.184.216.34") / TCP(sport=50000 + i, dport=443, flags="PA"), 1e9 + i))
    for port in range(1, 101):  # SYN sweep over 100 ports
        pkts.append(stamp(Ether() / IP(src="10.0.0.66", dst="10.0.0.5") / TCP(sport=4444, dport=port, flags="S"), 1e9 + 100 + port))
    pkts.append(stamp(Ether(type=0x88CC)))  # must be skipped
    pcap = str(tmp_path / "t.pcap")
    wrpcap(pcap, pkts)

    seen = []
    agent = MonitoringAgent(db, settings, offline=pcap)
    agent.subscribe(lambda batch: seen.extend(batch))
    agent.start()
    agent.wait_offline()
    agent.stop()

    snap = agent.snapshot()
    assert snap["captured"] == 130 and snap["stored"] == 130 and snap["dropped"] == 0
    assert snap["protocols"] == {"TCP": 130}
    assert db.count_events() == 130 and len(seen) == 130
    ports = db.query("SELECT COUNT(DISTINCT dst_port) n FROM network_events WHERE src_ip='10.0.0.66'")[0]["n"]
    assert ports == 100
    acts = [a["action"] for a in db.query("SELECT action FROM agent_activities ORDER BY timestamp")]
    assert acts[0] == "capture_started" and acts[-1] == "capture_stopped"


def test_queue_overflow_counts_drops(tmp_path, settings, db):
    settings.queue_size = 5
    agent = MonitoringAgent(db, settings)  # writer not started -> queue fills
    for i in range(20):
        agent._on_packet(stamp(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(dport=i + 1)))
    assert agent.stats["captured"] == 5 and agent.stats["dropped"] == 15

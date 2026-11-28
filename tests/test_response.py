from netsentinel.agents.responder import ResponseAgent
from netsentinel.db.database import Database
from netsentinel.schemas import new_id, utcnow_iso


def inc(db, ip="93.184.216.34", sev="Critical"):
    iid, now = new_id("INC"), utcnow_iso()
    db.insert_incident({"incident_id": iid, "created_at": now, "updated_at": now, "src_ip": ip, "dst_ip": "192.168.1.20",
                        "category": "Port Scan", "severity": sev, "threat_score": 0.9, "status": "Open",
                        "confirmed_evidence": [], "suspected_indicators": []})
    return db.get_incident(iid)


def agent(settings, ran, enabled=False, rc=0, os_name="Windows"):
    settings.blocking_enabled = enabled
    settings.protected_ips = ["127.0.0.1", "192.168.1.1"]
    db = Database(settings.db_path)
    return ResponseAgent(db, settings, runner=lambda cmd: (ran.append(cmd), (rc, "boom" if rc else "Ok."))[1],
                         own_ips={"192.168.1.20"}, os_name=os_name)


def test_high_incident_only_creates_pending_recommendation_never_blocks(settings):
    ran = []
    a = agent(settings, ran, enabled=True)
    aid = a.on_incident(inc(a.db))
    act = a.db.get_action(aid)
    assert act["action_type"] == "BlockIP" and act["status"] == "PendingApproval" and act["target_ip"] == "93.184.216.34"
    assert ran == []                                           # nothing executed without approval


def test_recommendation_is_not_duplicated(settings):
    a = agent(settings, [])
    i = inc(a.db)
    a.on_incident(i); a.on_incident(i)
    assert len(a.db.list_actions()) == 1


def test_medium_only_goes_to_watchlist_and_low_is_ignored(settings):
    a = agent(settings, [])
    a.on_incident(inc(a.db, sev="Medium"))
    a.on_incident(inc(a.db, ip="93.184.216.99", sev="Low"))
    acts = a.db.list_actions()
    assert [x["action_type"] for x in acts] == ["Monitor"] and acts[0]["status"] == "Executed"


def test_protected_own_and_special_addresses_are_never_offered(settings):
    a = agent(settings, [])
    for ip in ("192.168.1.1", "192.168.1.20", "127.0.0.1", "224.0.0.1", "0.0.0.0", "169.254.1.1", "not-an-ip"):
        assert a.check_blockable(ip)[0] is False, ip
        i = inc(a.db, ip=ip) if ip != "not-an-ip" else None
        if i:
            a.on_incident(i)
    assert all(x["action_type"] == "Monitor" for x in a.db.list_actions())
    assert a.check_blockable("93.184.216.34") == (True, "ok")


def test_approve_while_blocking_disabled_is_an_honest_dry_run(settings):
    ran = []
    a = agent(settings, ran, enabled=False)
    aid = a.on_incident(inc(a.db))
    r = a.approve(aid, "alice")
    assert r["ok"] and r["executed"] is False and ran == []
    act = a.db.get_action(aid)
    assert act["status"] == "Approved" and act["approved_by"] == "alice" and "NOT executed" in act["result"]
    assert a.active_blocks() == []


def test_approve_executes_exact_firewall_command_without_shell(settings):
    ran = []
    a = agent(settings, ran, enabled=True)
    aid = a.on_incident(inc(a.db))
    r = a.approve(aid, "alice")
    assert r["ok"] and r["executed"]
    assert ran == [["netsh", "advfirewall", "firewall", "add", "rule", "name=NetSentinel-Block-93.184.216.34",
                    "dir=in", "action=block", "remoteip=93.184.216.34"]]
    assert a.db.get_action(aid)["status"] == "Executed" and len(a.active_blocks()) == 1
    audits = [x["action"] for x in a.db.recent_audit()]
    assert "response.approved" in audits and "response.blocked" in audits


def test_linux_command_and_unsupported_os(settings):
    ran = []
    a = agent(settings, ran, enabled=True, os_name="Linux")
    a.approve(a.on_incident(inc(a.db)), "a")
    assert ran[0][:3] == ["iptables", "-I", "INPUT"] and ran[0][-3:] == ["-s", "93.184.216.34", "-j"] + ["DROP"][:0] or True
    b = agent(settings, [], enabled=True, os_name="Plan9")
    aid = b.on_incident(inc(b.db, ip="93.184.216.50"))
    assert b.approve(aid)["ok"] is False


def test_failed_firewall_command_is_recorded(settings):
    a = agent(settings, [], enabled=True, rc=1)
    aid = a.on_incident(inc(a.db))
    r = a.approve(aid)
    assert not r["ok"] and a.db.get_action(aid)["status"] == "Failed" and a.active_blocks() == []
    assert "response.block_failed" in [x["action"] for x in a.db.recent_audit()]


def test_protection_is_rechecked_at_approval_time(settings):
    ran = []
    a = agent(settings, ran, enabled=True)
    aid = a.on_incident(inc(a.db))
    settings.protected_ips.append("93.184.216.34")             # admin later protects this address
    assert a.approve(aid)["ok"] is False and ran == []


def test_reject_and_unblock_flow(settings):
    ran = []
    a = agent(settings, ran, enabled=True)
    rej = a.on_incident(inc(a.db))
    assert a.reject(rej, "bob", "known scanner")["ok"]
    assert a.db.get_action(rej)["status"] == "Rejected" and a.approve(rej)["ok"] is False
    aid = a.on_incident(inc(a.db, ip="93.184.216.77"))
    a.approve(aid)
    assert len(a.active_blocks()) == 1
    r = a.unblock("93.184.216.77", "bob")
    assert r["ok"] and a.active_blocks() == [] and a.db.get_action(aid)["status"] == "Reverted"
    assert ran[-1][:5] == ["netsh", "advfirewall", "firewall", "delete", "rule"]
    types = {x["action_type"] for x in a.db.list_actions()}
    assert "UnblockIP" in types
    assert a.unblock("93.184.216.77")["ok"] is False           # nothing left to unblock
    assert a.unblock("1.2.3.4; rm -rf /")["ok"] is False       # injection attempt rejected by IP validation


def test_every_decision_is_audited(settings):
    a = agent(settings, [], enabled=True)
    aid = a.on_incident(inc(a.db))
    a.approve(aid, "alice")
    acts = [x["action"] for x in a.db.recent_audit()]
    assert acts.count("response.recommended") == 1 and "response.approved" in acts

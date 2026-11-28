import smtplib
import socketserver
import threading

from netsentinel.agents.emailer import EmailAlertAgent, render_email
from netsentinel.db.database import Database
from netsentinel.schemas import new_id, utcnow_iso


def make_incident(db, sev="Critical", src="203.0.113.7", category="Port Scan", summary="<b>bad</b> & worse"):
    iid, now = new_id("INC"), utcnow_iso()
    db.insert_incident({"incident_id": iid, "created_at": now, "updated_at": now, "src_ip": src, "dst_ip": "192.168.1.20",
                        "category": category, "severity": sev, "threat_score": 0.93, "status": "Open",
                        "confirmed_evidence": ["1000 ports probed <script>"], "suspected_indicators": ["maybe recon"],
                        "summary": summary, "recommendation": "Approve block"})
    return iid


def test_email_contains_all_required_fields_and_escapes_html(db):
    inc = db.get_incident(make_incident(db))
    subject, text, page = render_email(inc)
    for needle in (inc["incident_id"], "203.0.113.7", "192.168.1.20", "Port Scan", "Critical", "maybe recon",
                   "Approve block", "UTC"):
        assert needle in text, needle
        assert needle in page, needle
    assert "1000 ports probed <script>" in text
    assert "<script>" not in page and "&lt;script&gt;" in page      # evidence is escaped
    assert "[CRITICAL]" in subject and inc["incident_id"] in subject
    assert "Confirmed evidence" in page and "Suspected" in page


def test_sends_high_incident_and_records_latency(db, mail_settings, sent):
    a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings, sender=sent.append)
    iid = make_incident(a.db)
    res = a.process(iid)
    assert res["status"] == "Sent" and res["latency_ms"] >= 0
    assert len(sent) == 1 and sent[0]["To"] == "admin@example.com" and sent[0]["X-NetSentinel-Incident"] == iid
    assert sent[0].get_body(("html",)) is not None
    row = a.db.list_notifications()[0]
    assert row["status"] == "Sent" and row["sent_at"] and row["latency_ms"] == res["latency_ms"]


def test_below_threshold_is_not_queued(mail_settings, sent):
    a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings, sender=sent.append)
    a.notify({"incident_id": "X", "severity": "Medium"})
    a.notify({"incident_id": "Y", "severity": "High"})
    assert a._q.qsize() == 1
    mail_settings.alert_min_severity = "Critical"          # configurable threshold
    a.notify({"incident_id": "Z", "severity": "High"})
    assert a._q.qsize() == 1


def test_duplicate_alert_prevention_and_escalation(mail_settings, sent):
    a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings, sender=sent.append)
    iid = make_incident(a.db, sev="High")
    assert a.process(iid)["status"] == "Sent"
    assert a.process(iid)["status"] == "Suppressed"                       # same incident, same severity
    a.db.update_incident(iid, {"severity": "Critical"})
    assert a.process(iid)["status"] == "Sent"                              # escalation is allowed through
    other = make_incident(a.db, sev="High")                                # new incident, same source+category
    assert a.process(other)["status"] == "Suppressed"                      # cross-incident cooldown
    assert len(sent) == 2
    statuses = [r["status"] for r in a.db.list_notifications()]
    assert statuses.count("Suppressed") == 2 and statuses.count("Sent") == 2   # history keeps suppressions


def test_cooldown_does_not_block_a_different_attacker(mail_settings, sent):
    a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings, sender=sent.append)
    assert a.process(make_incident(a.db, src="1.1.1.1"))["status"] == "Sent"
    assert a.process(make_incident(a.db, src="2.2.2.2"))["status"] == "Sent"


def test_smtp_failure_is_recorded_not_raised(mail_settings):
    def boom(msg):
        raise ConnectionRefusedError("smtp down")
    a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings, sender=boom)
    res = a.process(make_incident(a.db))
    assert res["status"] == "Failed" and "smtp down" in res["error"]
    assert a.db.list_notifications()[0]["status"] == "Failed"


def test_retries_then_succeeds(mail_settings):
    mail_settings.smtp_retries = 3
    calls = []

    def flaky(msg):
        calls.append(1)
        if len(calls) < 3:
            raise TimeoutError("slow")
    a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings, sender=flaky)
    a.sleep = lambda s: None
    assert a.process(make_incident(a.db))["status"] == "Sent" and len(calls) == 3


def test_unconfigured_smtp_is_reported_clearly(settings, db):
    settings = settings.model_copy(update={"smtp_user": "", "smtp_password": "", "admin_email": ""})
    a = EmailAlertAgent(db, settings, sender=lambda m: None)
    res = a.process(make_incident(db))
    assert res["status"] == "Failed" and "not configured" in res["error"]


def test_password_never_appears_in_message_or_history(db, mail_settings, sent):
    a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings, sender=sent.append)
    a.process(make_incident(a.db))
    assert "app-password-123" not in sent[0].as_string()
    assert "app-password-123" not in str(a.db.list_notifications())
    assert "app-password-123" not in repr(mail_settings)


class _FakeSMTP(socketserver.StreamRequestHandler):
    """Minimal SMTP server with AUTH PLAIN, used to exercise the real smtplib code path."""
    def handle(self):
        w = lambda s: (self.wfile.write((s + "\r\n").encode()), self.wfile.flush())
        w("220 fake ESMTP")
        data_mode, msg = False, []
        for raw in self.rfile:
            line = raw.decode().rstrip("\r\n")
            if data_mode:
                if line == ".":
                    self.server.messages.append("\n".join(msg)); data_mode = False; w("250 queued")
                else:
                    msg.append(line)
                continue
            cmd = line.upper()
            if cmd.startswith("EHLO"): self.wfile.write(b"250-fake\r\n250 AUTH PLAIN\r\n"); self.wfile.flush()
            elif cmd.startswith("AUTH"): self.server.auth.append(line); w("235 ok")
            elif cmd.startswith(("MAIL", "RCPT")): w("250 ok")
            elif cmd == "DATA": data_mode = True; msg = []; w("354 go")
            elif cmd == "QUIT": w("221 bye"); return
            else: w("250 ok")


def test_real_smtplib_path_against_local_server(mail_settings):
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _FakeSMTP)
    srv.messages, srv.auth = [], []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        mail_settings.smtp_host, mail_settings.smtp_port, mail_settings.smtp_security = "127.0.0.1", srv.server_address[1], "none"
        a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings)       # default SMTP sender
        res = a.process(make_incident(a.db))
        assert res["status"] == "Sent", res
        assert srv.auth and len(srv.messages) == 1
        assert "Port Scan" in srv.messages[0] and "203.0.113.7" in srv.messages[0]
        assert a.send_test()["ok"] is True
    finally:
        srv.shutdown()


def test_routine_updates_of_notified_incident_do_not_resend(mail_settings, sent):
    a = EmailAlertAgent(Database(mail_settings.db_path), mail_settings, sender=sent.append)
    iid = make_incident(a.db, sev="High")
    a.notify(a.db.get_incident(iid), "created")
    assert a._q.qsize() == 1
    item = a._q.get(); a.process(*item)
    a.notify(a.db.get_incident(iid), "updated")           # same severity, already sent: ignored silently
    assert a._q.qsize() == 0 and len(sent) == 1
    a.db.update_incident(iid, {"severity": "Critical"})
    a.notify(a.db.get_incident(iid), "escalated")          # escalation always goes through
    assert a._q.qsize() == 1

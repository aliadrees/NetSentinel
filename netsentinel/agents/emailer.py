"""Agent 4: Email Alert Agent (Gmail SMTP). Credentials come only from environment variables.

Latency definition: `latency_ms` = time from the incident triggering the alert (enqueue) until the
SMTP server accepted the message. Delivery into the inbox after that is outside NetSentinel's control.
"""
from __future__ import annotations

import html
import queue
import smtplib
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Callable, Optional

from netsentinel.agents.base import BaseAgent
from netsentinel.agents.investigator import sev_rank
from netsentinel.config import Settings
from netsentinel.db.database import Database
from netsentinel.schemas import new_id, utcnow_iso

SEV_COLOR = {"Low": "#3fb68b", "Medium": "#e8b931", "High": "#ee7b30", "Critical": "#e5484d"}


def render_email(inc: dict) -> tuple[str, str, str]:
    """Return (subject, plain_text, html) for an incident."""
    sev = inc["severity"]
    subject = f"[NetSentinel][{sev.upper()}] {inc['category']} from {inc['src_ip']} ({inc['incident_id']})"
    rows = [("Incident ID", inc["incident_id"]), ("Source IP", inc["src_ip"]),
            ("Destination IP", inc.get("dst_ip") or "multiple / not applicable"),
            ("Attack category", inc["category"]), ("Severity", f"{sev} (score {inc['threat_score']:.2f})"),
            ("Detection timestamp", inc["created_at"].replace("T", " ")[:19] + " UTC")]
    conf, susp = inc.get("confirmed_evidence") or [], inc.get("suspected_indicators") or []

    text = "\n".join([f"{k}: {v}" for k, v in rows] + ["", "CONFIRMED EVIDENCE (observed in packet headers):"]
                     + [f" - {c}" for c in conf] + ["", "SUSPECTED / INFERRED:"] + [f" - {s}" for s in susp]
                     + ["", "AI INVESTIGATION SUMMARY:", inc.get("summary") or "", "",
                        "RECOMMENDED ACTION:", inc.get("recommendation") or "",
                        "", "Open the NetSentinel dashboard > Response Management to approve or reject actions."])

    e = html.escape
    color = SEV_COLOR.get(sev, "#888")
    trs = "".join(f'<tr><td style="padding:6px 12px;color:#8a97a8;width:170px">{e(k)}</td>'
                  f'<td style="padding:6px 12px;color:#e6edf5;font-family:Consolas,monospace">{e(str(v))}</td></tr>'
                  for k, v in rows)
    li = lambda xs: "".join(f'<li style="margin:4px 0">{e(x)}</li>' for x in xs) or "<li>none</li>"
    page = f"""<!doctype html><html><body style="margin:0;background:#0b1220;font-family:Segoe UI,Arial,sans-serif">
<div style="max-width:680px;margin:0 auto;padding:20px">
 <div style="background:#111b2e;border:1px solid #22314d;border-left:6px solid {color};border-radius:8px">
  <div style="padding:16px 20px;border-bottom:1px solid #22314d">
   <div style="color:#8a97a8;font-size:12px">NetSentinel Security Alert</div>
   <div style="color:#fff;font-size:20px;font-weight:600;margin-top:4px">{e(inc['category'])}
     <span style="background:{color};color:#0b1220;border-radius:4px;padding:2px 10px;font-size:13px;margin-left:8px">{e(sev)}</span></div>
  </div>
  <table style="width:100%;border-collapse:collapse;font-size:14px">{trs}</table>
  <div style="padding:14px 20px;color:#e6edf5;font-size:14px">
   <div style="color:#3fb68b;font-weight:600">Confirmed evidence <span style="color:#8a97a8;font-weight:400">(observed in packet headers)</span></div>
   <ul style="margin:6px 0 14px 18px;padding:0">{li(conf)}</ul>
   <div style="color:#e8b931;font-weight:600">Suspected / inferred</div>
   <ul style="margin:6px 0 14px 18px;padding:0">{li(susp)}</ul>
   <div style="font-weight:600">AI investigation summary</div>
   <p style="margin:6px 0 14px;line-height:1.5">{e(inc.get('summary') or '')}</p>
   <div style="font-weight:600">Recommended security action</div>
   <p style="margin:6px 0 4px;line-height:1.5">{e(inc.get('recommendation') or '')}</p>
  </div>
  <div style="padding:12px 20px;border-top:1px solid #22314d;color:#8a97a8;font-size:12px">
   Nothing is blocked automatically. Open the dashboard &rarr; Response Management to approve or reject actions.</div>
 </div></div></body></html>"""
    return subject, text, page


class EmailAlertAgent(BaseAgent):
    name = "email_alert"

    def __init__(self, db: Database, settings: Settings, sender: Optional[Callable[[EmailMessage], None]] = None):
        super().__init__(db)
        self.s = settings
        self.sender = sender or self._smtp_send
        self.sleep = time.sleep
        self._q: queue.Queue = queue.Queue(maxsize=200)
        self._thread: Optional[threading.Thread] = None
        self.stats = {"queued": 0, "sent": 0, "failed": 0, "suppressed": 0}

    # ------------------------------------------------------------------ transport
    def _smtp_send(self, msg: EmailMessage) -> None:
        s = self.s
        ctx = ssl.create_default_context()
        if s.smtp_security == "ssl":
            srv = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=20, context=ctx)
        else:
            srv = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=20)
        try:
            srv.ehlo()
            if s.smtp_security == "starttls":
                srv.starttls(context=ctx)
                srv.ehlo()
            if s.smtp_user and s.smtp_password:
                srv.login(s.smtp_user, s.smtp_password)
            srv.send_message(msg)
        finally:
            try:
                srv.quit()
            except Exception:
                pass

    def _build(self, subject: str, text: str, page: Optional[str], incident_id: Optional[str]) -> EmailMessage:
        m = EmailMessage()
        m["From"], m["To"], m["Subject"] = self.s.smtp_user, self.s.admin_email, subject
        if incident_id:
            m["X-NetSentinel-Incident"] = incident_id
        m.set_content(text)
        if page:
            m.add_alternative(page, subtype="html")
        return m

    def _deliver(self, msg: EmailMessage) -> Optional[str]:
        """Send with retries. Returns None on success or a short error string."""
        err = "unknown error"
        for attempt in range(max(1, self.s.smtp_retries)):
            try:
                self.sender(msg)
                return None
            except smtplib.SMTPAuthenticationError:
                return "SMTP authentication failed (use a Gmail App Password, not your account password)"
            except Exception as ex:
                err = f"{type(ex).__name__}: {ex}"[:300]
                self.log.warning("email attempt %d failed: %s", attempt + 1, err)
                if attempt + 1 < self.s.smtp_retries:
                    self.sleep(min(2 ** attempt, 8))
        return err

    # ------------------------------------------------------------------ alert logic
    def should_alert(self, incident: dict, change: str = "created") -> bool:
        """Severity gate plus a cheap duplicate filter for routine updates of an already-notified incident."""
        if sev_rank(incident["severity"]) < sev_rank(self.s.alert_min_severity):
            return False
        if change == "updated" and self.db.query(
                "SELECT 1 FROM email_notifications WHERE incident_id=? AND status IN ('Sent','Pending') LIMIT 1",
                (incident["incident_id"],)):
            self.stats["suppressed"] += 1          # evidence refresh only; severity unchanged, already notified
            return False
        return True

    def notify(self, incident: dict, change: str = "created", prev: Optional[str] = None) -> None:
        """Subscriber hook: queue an alert if the incident meets the configured severity threshold."""
        if not self.should_alert(incident, change):
            return
        try:
            self._q.put_nowait((incident["incident_id"], time.perf_counter(), utcnow_iso()))
            self.stats["queued"] += 1
        except queue.Full:
            self.log.error("alert queue full")

    def _record(self, inc: dict, created_at: str, subject: str, status: str, **extra) -> str:
        nid = new_id("EML")
        self.db.insert("email_notifications", {
            "notification_id": nid, "incident_id": inc["incident_id"], "created_at": created_at,
            "recipient": self.s.admin_email or "(not configured)", "subject": subject, "status": status,
            "severity": inc["severity"], **extra})
        return nid

    def _suppression_reason(self, inc: dict) -> Optional[str]:
        rank = sev_rank(inc["severity"])
        prior = self.db.query("SELECT severity FROM email_notifications WHERE incident_id=? "
                              "AND status IN ('Sent','Pending')", (inc["incident_id"],))
        if prior and rank <= max(sev_rank(p["severity"]) for p in prior):
            return "duplicate: this incident was already notified at the same or higher severity"
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=self.s.alert_cooldown_seconds)).isoformat(timespec="microseconds")
        recent = self.db.query(
            "SELECT n.severity FROM email_notifications n JOIN incidents i ON i.incident_id=n.incident_id "
            "WHERE i.src_ip=? AND i.category=? AND n.status='Sent' AND n.sent_at>=? AND n.incident_id!=?",
            (inc["src_ip"], inc["category"], cutoff, inc["incident_id"]))
        if recent and rank <= max(sev_rank(r["severity"]) for r in recent):
            return f"cooldown: same source/category alerted within the last {self.s.alert_cooldown_seconds}s"
        return None

    def process(self, incident_id: str, t_start: Optional[float] = None, created_at: Optional[str] = None) -> dict:
        """Synchronous core: decide, send, record. Returns the stored notification summary."""
        t_start = t_start if t_start is not None else time.perf_counter()
        created_at = created_at or utcnow_iso()
        inc = self.db.get_incident(incident_id)
        if not inc:
            return {"status": "Failed", "error": "incident not found"}
        subject, text, page = render_email(inc)
        reason = self._suppression_reason(inc)
        if reason:
            nid = self._record(inc, created_at, subject, "Suppressed", error=reason)
            self.stats["suppressed"] += 1
            self.activity("alert_suppressed", incident_id=incident_id, reason=reason)
            return {"notification_id": nid, "status": "Suppressed", "error": reason}
        if not self.s.email_configured:
            err = "SMTP not configured (set NS_SMTP_USER, NS_SMTP_PASSWORD and NS_ADMIN_EMAIL in .env)"
            nid = self._record(inc, created_at, subject, "Failed", error=err)
            self.stats["failed"] += 1
            self.activity("alert_failed", "WARNING", incident_id=incident_id, error=err)
            return {"notification_id": nid, "status": "Failed", "error": err}
        nid = self._record(inc, created_at, subject, "Pending")
        err = self._deliver(self._build(subject, text, page, incident_id))
        if err is None:
            ms = round((time.perf_counter() - t_start) * 1000, 1)
            self.db.update("email_notifications", "notification_id", nid,
                           {"status": "Sent", "sent_at": utcnow_iso(), "latency_ms": ms})
            self.stats["sent"] += 1
            self.activity("alert_sent", incident_id=incident_id, latency_ms=ms, recipient=self.s.admin_email)
            return {"notification_id": nid, "status": "Sent", "latency_ms": ms}
        self.db.update("email_notifications", "notification_id", nid, {"status": "Failed", "error": err})
        self.stats["failed"] += 1
        self.activity("alert_failed", "ERROR", incident_id=incident_id, error=err)
        return {"notification_id": nid, "status": "Failed", "error": err}

    def send_custom(self, subject: str, text: str, page: Optional[str] = None) -> Optional[str]:
        """Send a non-incident mail (file-integrity digest, account lockout...). Returns None on success, else an error."""
        if not self.s.email_configured:
            return "SMTP not configured (set NS_SMTP_USER, NS_SMTP_PASSWORD and NS_ADMIN_EMAIL in .env)"
        return self._deliver(self._build(subject, text, page, None))

    def send_test(self, actor: str = "admin") -> dict:
        """Send a connectivity test mail (not tied to an incident, so not stored in the alert history)."""
        if not self.s.email_configured:
            return {"ok": False, "error": "SMTP not configured"}
        t0 = time.perf_counter()
        msg = self._build("[NetSentinel] Test email", "NetSentinel SMTP test: delivery works.",
                          "<p>NetSentinel SMTP test: <b>delivery works</b>.</p>", None)
        err = self._deliver(msg)
        res = {"ok": err is None, "latency_ms": round((time.perf_counter() - t0) * 1000, 1), "error": err}
        self.db.audit(actor, "email.test", self.s.admin_email, res)
        return res

    # ------------------------------------------------------------------ lifecycle
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._q.get(timeout=1.0)
            except queue.Empty:
                continue
            try:
                self.process(*item)
            except Exception:
                self.log.exception("email processing failed")
                self.activity("alert_error", "ERROR")

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="ns-email", daemon=True)
        self._thread.start()
        self.activity("email_agent_started", smtp_configured=self.s.email_configured,
                      min_severity=self.s.alert_min_severity)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def snapshot(self) -> dict:
        return {**self.stats, "smtp_configured": self.s.email_configured, "queue": self._q.qsize()}

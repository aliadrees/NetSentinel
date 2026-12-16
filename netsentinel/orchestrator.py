"""Wires the five agents together and manages their lifecycle.

Monitoring -> Detection -> Investigation -> (Email Alert, Response)
Agents run as threads in one process and communicate through callbacks; everything is persisted
to SQLite so the dashboard only ever shows stored data.
"""
from __future__ import annotations

import logging
import os
import re
import time
from typing import Any, Callable, Optional

from netsentinel.agents.detector import ThreatDetectionAgent
from netsentinel.agents.emailer import EmailAlertAgent
from netsentinel.agents.fim import FileIntegrityAgent
from netsentinel.agents.investigator import InvestigationAgent
from netsentinel.agents.responder import ResponseAgent
from netsentinel.auth import AuthService
from netsentinel.config import Settings, get_settings
from netsentinel.db.database import SEVERITIES, Database
from netsentinel.mfa.service import MfaService

log = logging.getLogger("orchestrator")

# runtime-editable settings: key -> (kind, min, max)
RUNTIME_KEYS: dict[str, tuple] = {
    "alert_min_severity": ("choice", SEVERITIES),
    "alert_cooldown_seconds": ("int", 5, 86400),
    "admin_email": ("email",),
    "blocking_enabled": ("bool",),
    "window_seconds": ("int", 2, 120),
    "portscan_ports": ("int", 2, 10000),
    "slow_portscan_ports": ("int", 5, 10000),
    "sweep_hosts": ("int", 2, 10000),
    "conn_rate": ("int", 2, 100000),
    "volume_pps": ("int", 10, 1000000),
    "detection_cooldown_seconds": ("int", 5, 3600),
    "fim_paths": ("paths",),
    "fim_alert_min_severity": ("choice", SEVERITIES),
    "fim_interval_seconds": ("int", 2, 3600),
}
THRESHOLD_KEYS = {"window_seconds", "portscan_ports", "slow_portscan_ports", "sweep_hosts", "conn_rate",
                  "volume_pps", "detection_cooldown_seconds"}


def validate_setting(key: str, value: Any) -> Any:
    if key not in RUNTIME_KEYS:
        raise ValueError(f"setting '{key}' cannot be changed at runtime")
    spec = RUNTIME_KEYS[key]
    kind = spec[0]
    if kind == "choice":
        if value not in spec[1]:
            raise ValueError(f"{key} must be one of {list(spec[1])}")
        return value
    if kind == "int":
        v = int(value)
        if not spec[1] <= v <= spec[2]:
            raise ValueError(f"{key} must be between {spec[1]} and {spec[2]}")
        return v
    if kind == "bool":
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return bool(value)
    if kind == "email":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", str(value)):
            raise ValueError("admin_email is not a valid e-mail address")
        return str(value)
    if kind == "paths":
        items = value.split(";") if isinstance(value, str) else list(value)
        out: list[str] = []
        for raw in items:
            raw = str(raw).strip().strip('"')
            if not raw:
                continue
            if "\x00" in raw:
                raise ValueError("invalid path")
            full = os.path.abspath(os.path.expanduser(raw))
            if not os.path.exists(full):
                raise ValueError(f"path does not exist: {full}")
            if os.path.dirname(full) == full:
                raise ValueError("watching a whole drive/root is not allowed; choose a folder")
            if full not in out:
                out.append(full)
        if len(out) > 20:
            raise ValueError("at most 20 watched paths")
        return out
    raise ValueError("bad setting spec")


class Orchestrator:
    def __init__(self, settings: Optional[Settings] = None, capture: bool = True, replay: Optional[str] = None,
                 sender: Optional[Callable] = None, runner: Optional[Callable] = None,
                 synchronous: bool = False):
        self.s = settings or get_settings()
        cloud_mode = os.getenv("NS_CLOUD_MODE", "false").strip().lower() in {"1", "true", "yes", "on"}
        require_existing = (
            not cloud_mode
            and os.getenv("NS_REQUIRE_EXISTING_DB", "false").strip().lower()
            in {"1", "true", "yes", "on"}
        )
        self.db = Database(self.s.db_path, require_existing=require_existing)
        self.synchronous = synchronous            # tests: no threads, every step runs inline
        self.started = False
        self.capture_error: Optional[str] = None
        self._load_overrides()

        self.monitor = None
        self.forwarder = None
        cloud_mode = os.getenv("NS_CLOUD_MODE", "false").strip().lower() in ("1", "true", "yes", "on")
        if capture or replay:
            from netsentinel.agents.monitor import MonitoringAgent   # imported lazily (needs Scapy/Npcap)
            self.monitor = MonitoringAgent(self.db, self.s, offline=replay)
        if (capture and not replay and not self.synchronous and not cloud_mode
                and os.getenv("NS_AGENT_TOKEN", "").strip()):
            from netsentinel.agents.forwarder import RailwayEventForwarder
            self.forwarder = RailwayEventForwarder()
        self.detector = ThreatDetectionAgent(self.db, self.s)
        self.investigator = InvestigationAgent(self.db, self.s)
        self.emailer = EmailAlertAgent(self.db, self.s, sender)
        self.responder = ResponseAgent(self.db, self.s, runner)
        self.fim = FileIntegrityAgent(self.db, self.s, self.emailer)
        self.auth = AuthService(self.db, self.s.login_max_failures, self.s.login_lockout_seconds,
                                self.s.session_timeout_seconds, on_lockout=self._notify_lockout)
        self.initial_credentials = self.auth.ensure_initial_admin()      # "user / password" shown once, or None
        self.mfa = MfaService(self.db, self.s, self.auth, on_recovery_used=self._notify_recovery)
        self._wire()

    # ------------------------------------------------------------------ wiring
    def _wire(self) -> None:
        if self.monitor:
            self.monitor.subscribe(self.detector.enqueue if not self.synchronous else self.detector.handle_batch)
        if self.monitor and self.forwarder:
            self.monitor.subscribe(self.forwarder.submit)
        if self.synchronous:
            self.detector.subscribe(self.investigator.investigate)
            self.investigator.subscribe(self._email_now)
        else:
            self.detector.subscribe(self.investigator.handle)
            self.investigator.subscribe(self.emailer.notify)
        self.investigator.subscribe(self.responder.on_incident)

    def _notify_lockout(self, username: str, client: str) -> None:
        """E-mail the administrator when an account is locked by repeated failed logins."""
        err = self.emailer.send_custom(
            f"[NetSentinel][SECURITY] Account '{username}' locked after failed logins",
            f"Account '{username}' was locked for {self.s.login_lockout_seconds} s after {self.s.login_max_failures} failed "
            f"login attempts (client: {client}).\nIf this was not you, someone may be guessing the password.")
        self.db.log_activity("auth", "lockout_email_" + ("sent" if err is None else "failed"),
                             "INFO" if err is None else "WARNING", None, {"user": username, "error": err})

    def _notify_recovery(self, username: str, client: str) -> None:
        """E-mail the administrator when a one-time recovery code is used to sign in."""
        self.emailer.send_custom(f"[NetSentinel][SECURITY] Recovery code used by '{username}'",
                                 f"'{username}' signed in with a one-time recovery code (client: {client}).\n"
                                 "If this was not you, revoke USB keys and regenerate recovery codes immediately.")

    def _email_now(self, inc: dict, change: str, prev: Optional[str]) -> None:
        if self.emailer.should_alert(inc, change):
            self.emailer.process(inc["incident_id"])

    def ingest(self, events: list, device_id: Optional[str] = None) -> None:
        """Store and analyze events under the authenticated device identity."""
        self.db.insert_events(events, device_id=device_id)
        if self.synchronous:
            self.detector.handle_batch(events, device_id=device_id)
        else:
            self.detector.enqueue(events, device_id=device_id)

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self.started:
            return
        self.responder.start()
        if getattr(self.s, "mfa_monitor_usb", True) and not self.synchronous:
            self.mfa.start()                       # background USB insertion/removal monitor (only while running)
        if not self.synchronous:
            self.emailer.start()
            self.investigator.start()
            self.detector.start()
            self.fim.start()
        if self.forwarder:
            try:
                self.forwarder.start()
            except Exception:
                log.exception("could not start Railway event forwarder")
                self.forwarder = None
        if self.monitor:
            try:
                self.monitor.start()
                time.sleep(1.0)                    # give the sniffer thread a moment to fail fast
                self.capture_error = self.monitor.capture_error()
            except Exception as ex:
                self.capture_error = f"{type(ex).__name__}: {ex}"
            if self.capture_error:
                log.error("capture failed: %s", self.capture_error)
                self.db.log_activity("monitoring", "capture_failed", "ERROR", None,
                                     {"error": self.capture_error,
                                      "hint": "Windows: install Npcap and run the terminal as Administrator"})
        self.started = True

    def stop(self) -> None:
        if not self.started:
            return
        try:
            self.mfa.stop()
        except Exception:
            log.exception("error stopping mfa")
        for agent in (self.monitor, self.detector, self.investigator, self.emailer, self.responder, self.fim):
            if agent:
                try:
                    agent.stop()
                except Exception:
                    log.exception("error stopping %s", agent.name)
        if self.forwarder:
            try:
                self.forwarder.stop()
            except Exception:
                log.exception("error stopping Railway event forwarder")
        self.started = False

    def status(self) -> dict:
        def alive(a) -> bool:
            t = getattr(a, "_thread", None)
            return bool(t and t.is_alive())
        agents = {
            "monitoring": {"running": self.monitor.is_running() if self.monitor else False,
                           "source": ("PCAP REPLAY" if self.monitor.offline else "LIVE INTERFACE")
                                     if self.monitor else "STOPPED",
                           "error": self.capture_error, **(self.monitor.snapshot() if self.monitor else {})},
            "threat_detection": {"running": alive(self.detector), **self.detector.snapshot()},
            "investigation": {"running": alive(self.investigator), **self.investigator.snapshot()},
            "email_alert": {"running": alive(self.emailer), **self.emailer.snapshot()},
            "response": {"running": self.started, **self.responder.snapshot()},
            "file_integrity": {"running": alive(self.fim), **self.fim.snapshot()},
        }
        return {"started": self.started, "agents": agents}

    # ------------------------------------------------------------------ settings
    def _load_overrides(self) -> None:
        for k in RUNTIME_KEYS:
            v = self.db.get_setting(k)
            if v is not None:
                setattr(self.s, k, v)

    def settings_view(self) -> dict:
        s = self.s
        return {**{k: getattr(s, k) for k in RUNTIME_KEYS},
                "smtp_configured": s.email_configured, "smtp_host": s.smtp_host, "smtp_user": s.smtp_user,
                "capture_iface": s.capture_iface or "default", "bpf_filter": s.bpf_filter,
                "protected_ips": s.protected_ips, "ml_enabled": s.ml_enabled,
                "fim_exclude": s.fim_exclude}

    def update_settings(self, changes: dict, actor: str = "admin") -> dict:
        clean = {k: validate_setting(k, v) for k, v in changes.items()}     # validate everything first
        for k, v in clean.items():
            setattr(self.s, k, v)
            self.db.set_setting(k, v)
        if "fim_paths" in clean:
            clean["fim_paths"] = list(clean["fim_paths"])
        if clean.keys() & THRESHOLD_KEYS:
            self.detector.apply_thresholds()
        self.db.audit(actor, "settings.updated", None, clean)
        return self.settings_view()

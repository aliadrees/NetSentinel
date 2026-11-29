"""Agent 5: Automated Response Agent.

Safety model:
  * NetSentinel NEVER blocks automatically. High/Critical incidents only create a *pending* BlockIP
    recommendation that an administrator must approve.
  * Protected IPs, this machine's own addresses, loopback, multicast, unspecified and link-local
    addresses can never be blocked.
  * Blocking is OFF by default (NS_BLOCKING_ENABLED=false): approving then records the decision
    but changes nothing on the firewall (dry run) and says so explicitly.
  * Firewall commands are built as argument lists (no shell) from a validated IP address.
  * Every step is written to the audit log.
"""
from __future__ import annotations

import ipaddress
import platform
import socket
import subprocess
from typing import Callable, Optional

from netsentinel.agents.base import BaseAgent
from netsentinel.agents.investigator import sev_rank
from netsentinel.config import Settings
from netsentinel.db.database import Database
from netsentinel.schemas import new_id, utcnow_iso

RULE_PREFIX = "NetSentinel-Block-"


def local_ips() -> set[str]:
    ips = {"127.0.0.1", "::1"}
    try:
        ips |= {i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None)}
    except OSError:
        pass
    try:                                    # address of the default outbound interface (sends nothing)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return ips


def run_command(cmd: list[str]) -> tuple[int, str]:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, shell=False)
    return p.returncode, (p.stdout + p.stderr).strip()[:500]


class ResponseAgent(BaseAgent):
    name = "response"

    def __init__(self, db: Database, settings: Settings,
                 runner: Optional[Callable[[list[str]], tuple[int, str]]] = None,
                 own_ips: Optional[set[str]] = None, os_name: Optional[str] = None):
        super().__init__(db)
        self.s = settings
        self.runner = runner or run_command
        self._own_ips = own_ips
        self.os_name = os_name or platform.system()
        self.stats = {"recommended": 0, "approved": 0, "rejected": 0, "blocked": 0, "unblocked": 0}

    # ------------------------------------------------------------------ safety
    def own_ips(self) -> set[str]:
        if self._own_ips is None:
            self._own_ips = local_ips()
        return self._own_ips

    def check_blockable(self, ip: str) -> tuple[bool, str]:
        try:
            a = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False, "not a valid IP address"
        if a.is_loopback or a.is_multicast or a.is_unspecified or a.is_link_local or ip == "255.255.255.255":
            return False, "loopback / multicast / unspecified / link-local addresses are never blocked"
        if ip in self.s.protected_ips:
            return False, "address is in NS_PROTECTED_IPS"
        if ip in self.own_ips():
            return False, "address belongs to this machine"
        return True, "ok"

    # ------------------------------------------------------------------ recommendation
    def _exists(self, incident_id: str, action_type: str, ip: str) -> bool:
        return bool(self.db.query(
            "SELECT 1 FROM response_actions WHERE incident_id=? AND action_type=? AND target_ip=? "
            "AND status IN ('PendingApproval','Approved','Executed') LIMIT 1", (incident_id, action_type, ip)))

    def _new_action(self, incident_id: str, action_type: str, ip: Optional[str], status: str, result: str = "") -> str:
        aid = new_id("ACT")
        self.db.insert("response_actions", {
            "action_id": aid, "incident_id": incident_id, "created_at": utcnow_iso(), "action_type": action_type,
            "target_ip": ip, "status": status, "result": result or None,
            "executed_at": utcnow_iso() if status == "Executed" else None})
        return aid

    def on_incident(self, inc: dict, change: str = "created", prev: Optional[str] = None) -> Optional[str]:
        """Subscriber hook. Creates recommendations only - never executes anything."""
        ip, rank, iid = inc["src_ip"], sev_rank(inc["severity"]), inc["incident_id"]
        if rank >= sev_rank("High"):
            ok, why = self.check_blockable(ip)
            if ok:
                if self._exists(iid, "BlockIP", ip):
                    return None
                aid = self._new_action(iid, "BlockIP", ip, "PendingApproval",
                                       f"Recommended: block {ip} ({inc['severity']} {inc['category']})")
                self.stats["recommended"] += 1
                self.db.audit("response_agent", "response.recommended", aid,
                              {"incident": iid, "ip": ip, "severity": inc["severity"]})
                self.activity("block_recommended", incident_id=iid, action_id=aid, ip=ip, awaiting="administrator approval")
                return aid
            if not self._exists(iid, "Monitor", ip):
                aid = self._new_action(iid, "Monitor", ip, "Executed",
                                       f"Block not offered: {why}. Source added to watchlist only.")
                self.activity("block_not_offered", incident_id=iid, ip=ip, reason=why)
                return aid
        elif rank >= sev_rank("Medium") and not self._exists(iid, "Monitor", ip):
            aid = self._new_action(iid, "Monitor", ip, "Executed", "Source added to watchlist (no network change).")
            self.activity("watchlist_added", incident_id=iid, ip=ip)
            return aid
        return None

    # ------------------------------------------------------------------ firewall
    def blocking_enabled(self) -> bool:
        return bool(self.s.blocking_enabled)

    def _commands(self, op: str, ip: str) -> Optional[list[str]]:
        name = RULE_PREFIX + ip
        if self.os_name == "Windows":
            if op == "block":
                return ["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in",
                        "action=block", f"remoteip={ip}"]
            return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"]
        if self.os_name == "Linux":
            return ["iptables", "-I" if op == "block" else "-D", "INPUT", "-s", ip, "-j", "DROP"]
        return None

    # ------------------------------------------------------------------ administrator decisions
    def approve(self, action_id: str, actor: str = "admin", device_id=None) -> dict:
        a = self.db.get_action(action_id, device_id=device_id)
        if not a:
            return {"ok": False, "error": "unknown action"}
        if a["action_type"] != "BlockIP" or a["status"] not in ("PendingApproval", "Approved"):
            return {"ok": False, "error": f"cannot approve an action in status {a['status']}"}
        ip = a["target_ip"]
        ok, why = self.check_blockable(ip)             # re-checked at execution time, not just at recommendation
        if not ok:
            self.db.update("response_actions", "action_id", action_id,
                           {"status": "Failed", "approved_by": actor, "result": f"Refused: {why}"})
            self.db.audit(actor, "response.refused", action_id, {"ip": ip, "reason": why})
            return {"ok": False, "error": f"refused: {why}"}
        self.db.audit(actor, "response.approved", action_id, {"ip": ip})
        self.stats["approved"] += 1
        cmd = self._commands("block", ip)
        if not self.blocking_enabled():
            msg = ("Approved but NOT executed: blocking is disabled (NS_BLOCKING_ENABLED=false). "
                   "Enable it in System Settings and approve again to apply. Would run: " + " ".join(cmd or ["(unsupported OS)"]))
            self.db.update("response_actions", "action_id", action_id,
                           {"status": "Approved", "approved_by": actor, "result": msg})
            self.db.audit(actor, "response.dry_run", action_id, {"ip": ip})
            return {"ok": True, "executed": False, "message": msg}
        if cmd is None:
            self.db.update("response_actions", "action_id", action_id,
                           {"status": "Failed", "approved_by": actor, "result": f"Unsupported OS: {self.os_name}"})
            return {"ok": False, "error": "unsupported operating system"}
        try:
            rc, out = self.runner(cmd)
        except Exception as ex:
            rc, out = 1, f"{type(ex).__name__}: {ex}"
        if rc == 0:
            self.db.update("response_actions", "action_id", action_id,
                           {"status": "Executed", "approved_by": actor, "executed_at": utcnow_iso(),
                            "result": f"Firewall rule {RULE_PREFIX}{ip} created"})
            self.db.audit(actor, "response.blocked", ip, {"action": action_id})
            self.activity("ip_blocked", incident_id=a["incident_id"], ip=ip, approved_by=actor)
            self.stats["blocked"] += 1
            return {"ok": True, "executed": True, "message": f"{ip} blocked"}
        self.db.update("response_actions", "action_id", action_id,
                       {"status": "Failed", "approved_by": actor,
                        "result": f"Firewall command failed (administrator rights needed?): {out}"})
        self.db.audit(actor, "response.block_failed", ip, {"action": action_id, "output": out})
        self.activity("block_failed", "ERROR", incident_id=a["incident_id"], ip=ip, output=out)
        return {"ok": False, "error": f"firewall command failed: {out}"}

    def reject(self, action_id: str, actor: str = "admin", reason: str = "", device_id=None) -> dict:
        a = self.db.get_action(action_id, device_id=device_id)
        if not a or a["status"] != "PendingApproval":
            return {"ok": False, "error": "action not found or not pending"}
        self.db.update("response_actions", "action_id", action_id,
                       {"status": "Rejected", "approved_by": actor, "result": reason or "Rejected by administrator"})
        self.db.audit(actor, "response.rejected", action_id, {"ip": a["target_ip"], "reason": reason})
        self.stats["rejected"] += 1
        return {"ok": True}

    def active_blocks(self, device_id=None) -> list[dict]:
        if device_id is None:
            return self.db.query(
                "SELECT * FROM response_actions WHERE action_type='BlockIP' AND status='Executed' "
                "ORDER BY executed_at DESC"
            )
        return self.db.query(
            "SELECT ra.* FROM response_actions ra "
            "JOIN incidents i ON i.incident_id=ra.incident_id "
            "WHERE ra.action_type='BlockIP' AND ra.status='Executed' AND i.device_id=? "
            "ORDER BY ra.executed_at DESC",
            (device_id,)
        )

    def unblock(self, ip: str, actor: str = "admin", device_id=None) -> dict:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {"ok": False, "error": "not a valid IP address"}
        rows = [r for r in self.active_blocks(device_id=device_id) if r["target_ip"] == ip]
        if not rows:
            return {"ok": False, "error": f"no active NetSentinel block for {ip}"}
        cmd = self._commands("unblock", ip)
        try:
            rc, out = self.runner(cmd) if cmd else (1, "unsupported OS")
        except Exception as ex:
            rc, out = 1, f"{type(ex).__name__}: {ex}"
        if rc != 0:
            self.db.audit(actor, "response.unblock_failed", ip, {"output": out})
            return {"ok": False, "error": f"firewall command failed: {out}"}
        for r in rows:
            self.db.update("response_actions", "action_id", r["action_id"], {"status": "Reverted"})
        aid = self._new_action(rows[0]["incident_id"], "UnblockIP", ip, "Executed", f"Firewall rule {RULE_PREFIX}{ip} removed")
        self.db.update("response_actions", "action_id", aid, {"approved_by": actor})
        self.db.audit(actor, "response.unblocked", ip, {"action": aid})
        self.activity("ip_unblocked", incident_id=rows[0]["incident_id"], ip=ip, by=actor)
        self.stats["unblocked"] += 1
        return {"ok": True, "message": f"{ip} unblocked"}

    # lifecycle (the agent is event-driven; no thread needed)
    def start(self) -> None:
        self.activity("response_agent_started", blocking_enabled=self.blocking_enabled(), os=self.os_name)

    def stop(self) -> None:
        pass

    def snapshot(self) -> dict:
        return {**self.stats, "blocking_enabled": self.blocking_enabled(), "active_blocks": len(self.active_blocks())}

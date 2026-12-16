"""Agent 3: AI Investigation Agent.

A deterministic, explainable correlation engine (no LLM needed): it gathers the stored packet
metadata around a detection, correlates detectors for the same source, classifies severity, and
writes a report that separates CONFIRMED evidence (observed in packet headers) from SUSPECTED
indicators (inference). Payloads are never inspected - encrypted content is not available.
"""
from __future__ import annotations

import ipaddress
import queue
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from netsentinel.agents.base import BaseAgent
from netsentinel.config import Settings
from netsentinel.db.database import SEVERITIES, Database
from netsentinel.detection.engine import Detection
from netsentinel.schemas import new_id, utcnow_iso

MIN_INCIDENT_SCORE = 0.4
SENSITIVE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 135: "MSRPC", 139: "NetBIOS",
                   445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC", 5985: "WinRM"}


def severity_for(score: float) -> str:
    return "Critical" if score >= 0.85 else "High" if score >= 0.65 else "Medium" if score >= 0.4 else "Low"


def sev_rank(s: Optional[str]) -> int:
    return SEVERITIES.index(s) if s in SEVERITIES else -1


def _ago(seconds: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="microseconds")


def _fmt(ts: Optional[str]) -> str:
    return ts[:19].replace("T", " ") + " UTC" if ts else "?"


_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def classify_ip(ip: Optional[str]) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return "unknown"
    if a.is_loopback:
        return "loopback"
    if any(a.version == n.version and a in n for n in _PRIVATE):
        return "private (internal)"
    return "public (external)" if a.is_global else "special-use / reserved"


class InvestigationAgent(BaseAgent):
    name = "investigation"

    def __init__(self, db: Database, settings: Settings):
        super().__init__(db)
        self.s = settings
        self._q: queue.Queue = queue.Queue(maxsize=1000)
        self._subs: list[Callable[[dict, str, Optional[str]], None]] = []
        self._thread: Optional[threading.Thread] = None
        self.stats = {"investigated": 0, "incidents_created": 0, "incidents_updated": 0, "below_threshold": 0, "dropped_queue": 0}

    def subscribe(self, cb: Callable[[dict, str, Optional[str]], None]) -> None:
        """cb(incident, change, previous_severity); change in created|escalated|updated."""
        self._subs.append(cb)

    def handle(self, det: Detection) -> None:
        try:
            self._q.put_nowait(det)
        except queue.Full:
            self.stats["dropped_queue"] += 1
            self.log.warning("investigation queue full; detection dropped")

    # ------------------------------------------------------------------ evidence gathering
    def _gather(self, src: str, since: str, device_id: Optional[str] = None) -> dict:
        scores = self.db.recent_scores(500, src_ip=src, since=since, device_id=device_id)
        starts = [r["window_start"] for r in scores if r["window_start"]]
        ends = [r["window_end"] for r in scores if r["window_end"]]
        w0, w1 = (min(starts), max(ends)) if starts and ends else (None, None)
        facts: dict = {"scores": scores, "w0": w0, "w1": w1}
        if not w0:
            return facts

        lo = (datetime.fromisoformat(w0) - timedelta(seconds=2)).isoformat(timespec="microseconds")
        hi = (datetime.fromisoformat(w1) + timedelta(seconds=5)).isoformat(timespec="microseconds")
        scope = " AND device_id=?" if device_id is not None else ""
        scope_params = [device_id] if device_id is not None else []

        facts["out"] = self.db.query(
            "SELECT COUNT(*) pkts, COALESCE(SUM(length),0) bytes, COUNT(DISTINCT dst_ip) hosts, "
            "COUNT(DISTINCT dst_port) ports, MIN(timestamp) first_ts, MAX(timestamp) last_ts "
            "FROM network_events WHERE src_ip=? AND timestamp BETWEEN ? AND ?" + scope,
            [src, lo, hi, *scope_params])[0]

        facts["scan_totals"] = {}
        for tgt in {r["details"].get("target_ip") for r in scores if r["detector"] == "port_scan"}:
            if tgt:
                facts["scan_totals"][tgt] = self.db.query(
                    "SELECT COUNT(DISTINCT dst_port) n FROM network_events WHERE src_ip=? AND dst_ip=? "
                    "AND timestamp BETWEEN ? AND ?" + scope,
                    [src, tgt, lo, hi, *scope_params])[0]["n"]

        facts["replies"] = self.db.query(
            "SELECT tcp_flags, COUNT(*) n FROM network_events WHERE dst_ip=? AND protocol='TCP' "
            "AND tcp_flags IN ('SA','RA','R') AND timestamp BETWEEN ? AND ?" + scope +
            " GROUP BY tcp_flags", [src, lo, hi, *scope_params])

        facts["open"] = self.db.query(
            "SELECT DISTINCT src_ip, src_port FROM network_events WHERE dst_ip=? AND protocol='TCP' "
            "AND tcp_flags='SA' AND timestamp BETWEEN ? AND ?" + scope +
            " ORDER BY src_port LIMIT 25", [src, lo, hi, *scope_params])
        return facts

    # ------------------------------------------------------------------ analysis
    def _analyze(self, src: str, dets: list[dict], facts: dict) -> dict:
        by_det: dict = {}
        for d in dets:                                   # strongest evidence per detector
            if d["detector"] not in by_det or d["score"] > by_det[d["detector"]]["score"]:
                by_det[d["detector"]] = d
        rule = {k: v for k, v in by_det.items() if k != "isolation_forest"}
        top = max(by_det.values(), key=lambda d: d["score"])
        primary = max(rule.values(), key=lambda d: d["score"]) if rule else top
        score = top["score"]
        confirmed, suspected, reasons = [], [], []

        sip = classify_ip(src)
        o = facts.get("out") or {}
        if o.get("pkts"):
            span = max((datetime.fromisoformat(o["last_ts"]) - datetime.fromisoformat(o["first_ts"])).total_seconds(), 0.001)
            confirmed.append(f"{o['pkts']} packets ({o['bytes']} bytes) sent by {src} to {o['hosts']} host(s) / "
                             f"{o['ports']} distinct port(s) between {_fmt(o['first_ts'])} and {_fmt(o['last_ts'])} "
                             f"(~{o['pkts'] / span:.0f} packets/s)")
        confirmed.append(f"Source {src} is a {sip} address")

        for det_name, d in rule.items():
            x = d["details"]
            if det_name == "port_scan":
                kind = "slow/stealth" if x.get("kind") == "slow" else "fast"
                ptypes = ", ".join("%s x%d" % (k, v) for k, v in x["probe_flags"].items())
                total = max(facts.get("scan_totals", {}).get(x["target_ip"], 0), x["distinct_ports"])
                confirmed.append(f"{total} distinct ports probed on {x['target_ip']} in total; the detector fired after "
                                 f"{x['distinct_ports']} ports within {x['window_s']}s ({kind} window, "
                                 f"threshold {x['threshold']}); probe types: {ptypes}")
                sens = [f"{p}/{SENSITIVE_PORTS[p]}" for p in x["ports_sample"] if p in SENSITIVE_PORTS]
                if sens:
                    confirmed.append("Sensitive service ports probed: " + ", ".join(sens))
                reasons.append("one source touched an unusually large number of ports on a single host")
            elif det_name == "host_sweep":
                confirmed.append(f"{x['distinct_hosts']} distinct hosts probed via {x['method']} within "
                                 f"{x['window_s']}s (threshold {x['threshold']})")
                reasons.append("one source contacted many different hosts in a short time")
            elif det_name == "conn_rate":
                confirmed.append(f"{x['syn_count']} SYN connection attempts to {x['target_ip']}:{x['target_port']} "
                                 f"in {x['window_s']}s (~{x['rate_per_s']}/s, threshold {x['threshold']})")
                reasons.append("repeated connection attempts to the same service")
            elif det_name == "volume":
                confirmed.append(f"{x['packets']} non-established packets ({x['bytes']} bytes) in {x['window_s']}s "
                                 f"(~{x['rate_pps']} pkt/s; protocols {x['protocols']})")
                reasons.append("traffic rate far above the configured limit")

        rep = {r["tcp_flags"]: r["n"] for r in facts.get("replies", [])}
        closed = rep.get("RA", 0) + rep.get("R", 0)
        opened = facts.get("open", [])
        if closed:
            confirmed.append(f"Targets answered with TCP RST on {closed} packet(s): the source hit closed ports")
        bonus_open = False
        if opened:
            ports = ", ".join(f"{r['src_ip']}:{r['src_port']}" for r in opened[:12])
            confirmed.append(f"Targets answered SYN-ACK: {len(opened)} open service(s) were discovered by the source ({ports})")
            bonus_open = True

        if "isolation_forest" in by_det:
            d = by_det["isolation_forest"]["details"]
            suspected.append(f"Traffic profile is a statistical outlier versus this network's learned baseline "
                             f"(decision {d['decision_function']}); anomaly is not proof of malicious intent")
            reasons.append("behaviour deviates from the learned baseline")
        if "port_scan" in rule or "host_sweep" in rule:
            suspected.append("Pattern is consistent with network reconnaissance preceding an attack; intent "
                             "cannot be proven from headers alone")
            suspected.append("Authorised scanners (e.g. IT staff running Nmap) generate identical traffic - verify "
                             "before blocking")
        if "conn_rate" in rule:
            suspected.append("May be a brute-force attempt or a SYN flood; a misbehaving client or retry loop is also possible")
        if bonus_open:
            suspected.append("Discovered open services may be targeted next (not yet observed)")
        suspected.append("Payload contents were not inspected; encrypted traffic cannot be read")

        # ---- composite score / severity ----
        score += min(0.10, 0.05 * (len(by_det) - 1))      # multi-detector corroboration
        if bonus_open:
            score += 0.05                                 # reconnaissance actually succeeded
        score = round(min(1.0, score), 4)
        sev = severity_for(score)

        category = primary["category"]
        if len(rule) > 1:
            category += " + " + " / ".join(sorted(v["category"] for k, v in rule.items() if v is not primary))
        pd_ = primary.get("details") or {}
        tgt = pd_.get("target_ip") or pd_.get("top_target") or primary.get("dst_ip")
        target_txt = f" targeting {tgt}" if tgt else ""
        summary = (f"{src}, a {sip} address, triggered {len(by_det)} detector(s) ({', '.join(sorted(by_det))}) and is classified "
                   f"as '{category}'{target_txt}. Why it is suspicious: {'; '.join(reasons) or 'statistical anomaly'}. "
                   f"Composite threat score {score:.2f} => {sev}. "
                   f"{len(confirmed)} observation(s) are confirmed from packet headers; {len(suspected)} are inferences.")
        return {"score": score, "severity": sev, "category": category, "dst_ip": tgt, "confirmed": confirmed,
                "suspected": suspected, "summary": summary, "reasons": reasons,
                "recommendation": self._recommend(sev, src, sip, tgt, opened)}

    @staticmethod
    def _recommend(sev: str, src: str, sip: str, tgt: Optional[str], opened: list) -> str:
        if sev in ("High", "Critical"):
            r = (f"Verify that {src} is not an authorised scanner, then approve blocking it in Response Management "
                 f"(administrator approval required; nothing is blocked automatically).")
            if sip.startswith("private"):
                r += " The source is an internal host: also check it for compromise and consider isolating it."
            if opened:
                r += f" Review the exposed services on {tgt or 'the target'} and close those that are not needed."
            return r
        if sev == "Medium":
            return f"Keep {src} on the watchlist and review its activity; no blocking recommended yet."
        return "No action needed; the event is recorded for context."

    # ------------------------------------------------------------------ main step
    def investigate(self, det: Detection) -> Optional[dict]:
        self.stats["investigated"] += 1
        src = det.src_ip
        if det.score < MIN_INCIDENT_SCORE:
            self.stats["below_threshold"] += 1
            return None
        existing = self.db.find_open_incident(
            src, _ago(self.s.correlation_window_seconds), device_id=det.device_id)
        since = existing["created_at"] if existing else _ago(self.s.correlation_window_seconds)
        self.activity("investigation_started", incident_id=existing["incident_id"] if existing else None,
                      src_ip=src, trigger=det.detector, step="collecting stored packet metadata and detector history")
        facts = self._gather(src, since, device_id=det.device_id)
        dets = facts["scores"] or [det.as_dict()]
        res = self._analyze(src, dets, facts)

        if existing:
            prev = existing["severity"]
            sev = res["severity"] if sev_rank(res["severity"]) >= sev_rank(prev) else prev   # never downgrade
            fields = {"severity": sev, "threat_score": max(res["score"], existing["threat_score"]),
                      "category": res["category"], "dst_ip": res["dst_ip"] or existing.get("dst_ip"),
                      "confirmed_evidence": res["confirmed"], "suspected_indicators": res["suspected"],
                      "summary": res["summary"], "recommendation": res["recommendation"]}
            self.db.update_incident(existing["incident_id"], fields)
            iid, change = existing["incident_id"], ("escalated" if sev_rank(sev) > sev_rank(prev) else "updated")
            self.stats["incidents_updated"] += 1
        else:
            iid, prev, change, now = new_id("INC"), None, "created", utcnow_iso()
            self.db.insert_incident({
                "incident_id": iid, "created_at": now, "updated_at": now, "src_ip": src, "dst_ip": res["dst_ip"],
                "category": res["category"], "severity": res["severity"], "threat_score": res["score"],
                "status": "Open", "confirmed_evidence": res["confirmed"], "suspected_indicators": res["suspected"],
                "summary": res["summary"], "recommendation": res["recommendation"],
                "device_id": det.device_id})
            self.stats["incidents_created"] += 1
        linked = self.db.link_events(iid, det.event_ids, device_id=det.device_id)
        inc = self.db.get_incident(iid, device_id=det.device_id)
        self.activity(f"incident_{change}", incident_id=iid, severity=inc["severity"], score=inc["threat_score"],
                      category=inc["category"], correlated_detectors=sorted({d["detector"] for d in dets}),
                      evidence_items=len(res["confirmed"]), linked_events=linked, reasoning=res["reasons"])
        for cb in self._subs:
            try:
                cb(inc, change, prev)
            except Exception:
                self.log.exception("incident subscriber failed")
        return inc

    # ------------------------------------------------------------------ lifecycle
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                det = self._q.get(timeout=1.0)
            except queue.Empty:
                continue
            try:
                self.investigate(det)
            except Exception:
                self.log.exception("investigation failed")
                self.activity("investigation_error", "ERROR", src_ip=det.src_ip)

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="ns-investigate", daemon=True)
        self._thread.start()
        self.activity("investigator_started")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        self.activity("investigator_stopped", **self.stats)

    def snapshot(self) -> dict:
        return {**self.stats, "queue": self._q.qsize()}

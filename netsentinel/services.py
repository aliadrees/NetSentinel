"""Read-side queries shared by the API (and therefore the dashboard). Everything is computed from
stored data; nothing here fabricates numbers. `anchor="latest"` measures time windows back from the
newest stored event instead of the wall clock (useful when replaying an old capture)."""
from __future__ import annotations

import io
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

import numpy as np
import pandas as pd

from netsentinel.db.database import SEVERITIES, Database

EXPORT_TABLES = {"incidents": "created_at", "network_events": "timestamp", "threat_scores": "timestamp",
                 "email_notifications": "created_at", "response_actions": "created_at",
                 "audit_log": "timestamp", "agent_activities": "timestamp", "fim_events": "timestamp"}


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="microseconds")


def _since(db: Database, minutes: int, anchor: Optional[str] = None) -> str:
    end = datetime.now(timezone.utc)
    if anchor == "latest":
        r = db.query("SELECT MAX(timestamp) t FROM network_events")[0]["t"]
        if r:
            end = datetime.fromisoformat(r)
    return _iso(end - timedelta(minutes=minutes))


def overview(db: Database, minutes: int = 5, anchor: Optional[str] = None) -> dict:
    since = _since(db, minutes, anchor)
    one = lambda sql, p=(): db.query(sql, p)[0]
    sev = {s: 0 for s in SEVERITIES}
    for r in db.query("SELECT severity, COUNT(*) n FROM incidents WHERE status IN ('Open','Investigating') "
                      "GROUP BY severity"):
        sev[r["severity"]] = r["n"]
    em = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) n FROM email_notifications GROUP BY status")}
    w = one("SELECT COUNT(*) n, COALESCE(SUM(length),0) b FROM network_events WHERE timestamp>=?", (since,))
    return {
        "events_total": one("SELECT COUNT(*) n FROM network_events")["n"],
        "window_minutes": minutes, "window_packets": w["n"], "window_bytes": w["b"],
        "last_event": one("SELECT MAX(timestamp) t FROM network_events")["t"],
        "incidents_total": one("SELECT COUNT(*) n FROM incidents")["n"],
        "open_by_severity": sev, "open_incidents": sum(sev.values()),
        "emails": {"Sent": em.get("Sent", 0), "Failed": em.get("Failed", 0), "Suppressed": em.get("Suppressed", 0)},
        "pending_approvals": one("SELECT COUNT(*) n FROM response_actions WHERE status='PendingApproval'")["n"],
        "active_blocks": one("SELECT COUNT(*) n FROM response_actions WHERE action_type='BlockIP' AND status='Executed'")["n"],
        "detections_total": one("SELECT COUNT(*) n FROM threat_scores")["n"],
    }


def traffic_series(db: Database, minutes: int = 15, bucket_s: int = 10, anchor: Optional[str] = None) -> list[dict]:
    rows = db.query(
        "SELECT (CAST(strftime('%s', substr(timestamp,1,19)) AS INTEGER) / ?) * ? AS b, COUNT(*) packets, "
        "COALESCE(SUM(length),0) bytes FROM network_events WHERE timestamp>=? GROUP BY b ORDER BY b",
        (bucket_s, bucket_s, _since(db, minutes, anchor)))
    return [{"time": datetime.fromtimestamp(r["b"], tz=timezone.utc).isoformat(), "packets": r["packets"],
             "bytes": r["bytes"]} for r in rows]


def protocol_series(db: Database, minutes: int = 15, bucket_s: int = 30, anchor: Optional[str] = None) -> list[dict]:
    rows = db.query(
        "SELECT (CAST(strftime('%s', substr(timestamp,1,19)) AS INTEGER) / ?) * ? AS b, protocol, COUNT(*) packets "
        "FROM network_events WHERE timestamp>=? GROUP BY b, protocol ORDER BY b",
        (bucket_s, bucket_s, _since(db, minutes, anchor)))
    return [{"time": datetime.fromtimestamp(r["b"], tz=timezone.utc).isoformat(), "protocol": r["protocol"],
             "packets": r["packets"]} for r in rows]


def protocols(db: Database, minutes: int = 15, anchor: Optional[str] = None) -> list[dict]:
    return db.query("SELECT protocol, COUNT(*) packets, COALESCE(SUM(length),0) bytes FROM network_events "
                    "WHERE timestamp>=? GROUP BY protocol ORDER BY packets DESC", (_since(db, minutes, anchor),))


def top_talkers(db: Database, minutes: int = 15, limit: int = 10, anchor: Optional[str] = None) -> list[dict]:
    return db.query("SELECT src_ip, COUNT(*) packets, COALESCE(SUM(length),0) bytes, COUNT(DISTINCT dst_ip) hosts, "
                    "COUNT(DISTINCT dst_port) ports FROM network_events WHERE timestamp>=? "
                    "GROUP BY src_ip ORDER BY packets DESC LIMIT ?", (_since(db, minutes, anchor), limit))


def top_ports(db: Database, minutes: int = 15, limit: int = 10, anchor: Optional[str] = None) -> list[dict]:
    return db.query("SELECT dst_port, protocol, COUNT(*) packets FROM network_events "
                    "WHERE timestamp>=? AND dst_port IS NOT NULL GROUP BY dst_port, protocol "
                    "ORDER BY packets DESC LIMIT ?", (_since(db, minutes, anchor), limit))


def packet_sizes(db: Database, minutes: int = 15, anchor: Optional[str] = None) -> list[dict]:
    return db.query("SELECT (length/100)*100 AS bin, COUNT(*) packets FROM network_events WHERE timestamp>=? "
                    "GROUP BY bin ORDER BY bin", (_since(db, minutes, anchor),))


def suspicious_ips(db: Database, limit: int = 10) -> list[dict]:
    out: dict = {}
    for i in db.list_incidents(1000):
        o = out.setdefault(i["src_ip"], {"src_ip": i["src_ip"], "incidents": 0, "max_score": 0.0,
                                         "severity": "Low", "category": i["category"], "last_seen": i["updated_at"]})
        o["incidents"] += 1
        if i["threat_score"] >= o["max_score"]:
            o.update(max_score=i["threat_score"], severity=i["severity"], category=i["category"])
        o["last_seen"] = max(o["last_seen"], i["updated_at"])
    return sorted(out.values(), key=lambda r: -r["max_score"])[:limit]


def severity_counts(db: Database) -> dict:
    c = {s: 0 for s in SEVERITIES}
    for r in db.query("SELECT severity, COUNT(*) n FROM incidents GROUP BY severity"):
        c[r["severity"]] = r["n"]
    return c


def incident_detail(db: Database, incident_id: str) -> Optional[dict]:
    inc = db.get_incident(incident_id)
    if not inc:
        return None
    return {**inc, "events": db.incident_events(incident_id, 200),
            "scores": db.recent_scores(100, src_ip=inc["src_ip"]),
            "notifications": db.query("SELECT * FROM email_notifications WHERE incident_id=? ORDER BY created_at DESC",
                                      (incident_id,)),
            "actions": db.query("SELECT * FROM response_actions WHERE incident_id=? ORDER BY created_at DESC",
                                (incident_id,))}


def email_stats(db: Database) -> dict:
    counts = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) n FROM email_notifications GROUP BY status")}
    lat = [r["latency_ms"] for r in db.query("SELECT latency_ms FROM email_notifications "
                                             "WHERE status='Sent' AND latency_ms IS NOT NULL")]
    stats = {"samples": len(lat)}
    if lat:
        a = np.array(lat)
        stats.update(avg_ms=round(float(a.mean()), 1), p50_ms=round(float(np.percentile(a, 50)), 1),
                     p95_ms=round(float(np.percentile(a, 95)), 1), min_ms=round(float(a.min()), 1),
                     max_ms=round(float(a.max()), 1))
    return {"counts": counts, "latency": stats}


def agent_summary(db: Database) -> list[dict]:
    return db.query("SELECT agent, COUNT(*) actions, MAX(timestamp) last_activity, "
                    "SUM(CASE WHEN level IN ('ERROR','WARNING') THEN 1 ELSE 0 END) problems "
                    "FROM agent_activities GROUP BY agent ORDER BY agent")


def export_csv(db: Database, table: str, limit: int = 50000) -> str:
    if table not in EXPORT_TABLES:                       # whitelist: table name is interpolated into SQL
        raise ValueError("unknown table")
    rows = db.query(f"SELECT * FROM {table} ORDER BY {EXPORT_TABLES[table]} DESC LIMIT ?", (limit,))
    buf = io.StringIO()
    pd.DataFrame(rows).to_csv(buf, index=False)
    return buf.getvalue()


def log_tail(path: str, lines: int = 200) -> list[str]:
    if not path or not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()[-lines:]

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


def _since(db: Database, minutes: int, anchor: Optional[str] = None,
           device_id: Optional[str] = None) -> str:
    end = datetime.now(timezone.utc)
    if anchor == "latest":
        if device_id is None:
            r = db.query("SELECT MAX(timestamp) t FROM network_events")[0]["t"]
        else:
            r = db.query("SELECT MAX(timestamp) t FROM network_events WHERE device_id=?",
                         (device_id,))[0]["t"]
        if r:
            end = datetime.fromisoformat(r)
    return _iso(end - timedelta(minutes=minutes))


def overview(db: Database, minutes: int = 5, anchor: Optional[str] = None,
             device_id: Optional[str] = None) -> dict:
    since = _since(db, minutes, anchor, device_id)
    event_where = " WHERE device_id=?" if device_id is not None else ""
    event_params = (device_id,) if device_id is not None else ()
    incident_where = " WHERE device_id=?" if device_id is not None else ""
    incident_params = (device_id,) if device_id is not None else ()
    action_filter = (" AND incident_id IN (SELECT incident_id FROM incidents WHERE device_id=?)"
                     if device_id is not None else "")
    action_params = (device_id,) if device_id is not None else ()
    sev = {s: 0 for s in SEVERITIES}
    for r in db.query(
        "SELECT severity,COUNT(*) n FROM incidents" + incident_where +
        (" AND" if incident_where else " WHERE") +
        " status IN ('Open','Investigating') GROUP BY severity",
        incident_params):
        sev[r["severity"]] = r["n"]
    em_sql = ("SELECT status,COUNT(*) n FROM email_notifications WHERE incident_id IN "
              "(SELECT incident_id FROM incidents WHERE device_id=?) GROUP BY status"
              if device_id is not None else
              "SELECT status,COUNT(*) n FROM email_notifications GROUP BY status")
    em = {r["status"]: r["n"] for r in db.query(em_sql, action_params)}
    w_sql = "SELECT COUNT(*) n,COALESCE(SUM(length),0) b FROM network_events WHERE timestamp>=?"
    w_params = [since]
    if device_id is not None:
        w_sql += " AND device_id=?"; w_params.append(device_id)
    w = db.query(w_sql, w_params)[0]
    def count(sql, params=()):
        return db.query(sql, params)[0]["n"]
    total_events = count("SELECT COUNT(*) n FROM network_events" + event_where, event_params)
    last_sql = "SELECT MAX(timestamp) t FROM network_events" + event_where
    last_event = db.query(last_sql, event_params)[0]["t"]
    total_incidents = count("SELECT COUNT(*) n FROM incidents" + incident_where, incident_params)
    detections_sql = "SELECT COUNT(*) n FROM threat_scores" + event_where
    detections = count(detections_sql, event_params)
    pending = count("SELECT COUNT(*) n FROM response_actions WHERE status='PendingApproval'" + action_filter,
                    action_params)
    blocks = count("SELECT COUNT(*) n FROM response_actions WHERE action_type='BlockIP' AND status='Executed'" + action_filter,
                   action_params)
    return {
        "events_total": total_events, "window_minutes": minutes,
        "window_packets": w["n"], "window_bytes": w["b"],
        "last_event": last_event, "incidents_total": total_incidents,
        "open_by_severity": sev, "open_incidents": sum(sev.values()),
        "emails": {"Sent": em.get("Sent", 0), "Failed": em.get("Failed", 0),
                   "Suppressed": em.get("Suppressed", 0)},
        "pending_approvals": pending, "active_blocks": blocks,
        "detections_total": detections,
    }


def _event_scope(device_id):
    return (" AND device_id=?", (device_id,)) if device_id is not None else ("", ())


def traffic_series(db: Database, minutes: int = 15, bucket_s: int = 10,
                   anchor: Optional[str] = None, device_id: Optional[str] = None) -> list[dict]:
    extra, params = _event_scope(device_id)
    rows = db.query(
        "SELECT (CAST(strftime('%s',substr(timestamp,1,19)) AS INTEGER)/?)*? AS b,"
        "COUNT(*) packets,COALESCE(SUM(length),0) bytes FROM network_events "
        "WHERE timestamp>=?" + extra + " GROUP BY b ORDER BY b",
        (bucket_s, bucket_s, _since(db, minutes, anchor, device_id), *params))
    return [{"time": datetime.fromtimestamp(r["b"], tz=timezone.utc).isoformat(),
             "packets": r["packets"], "bytes": r["bytes"]} for r in rows]


def protocol_series(db: Database, minutes: int = 15, bucket_s: int = 30,
                    anchor: Optional[str] = None, device_id: Optional[str] = None) -> list[dict]:
    extra, params = _event_scope(device_id)
    rows = db.query(
        "SELECT (CAST(strftime('%s',substr(timestamp,1,19)) AS INTEGER)/?)*? AS b,"
        "protocol,COUNT(*) packets FROM network_events WHERE timestamp>=?" +
        extra + " GROUP BY b,protocol ORDER BY b",
        (bucket_s, bucket_s, _since(db, minutes, anchor, device_id), *params))
    return [{"time": datetime.fromtimestamp(r["b"], tz=timezone.utc).isoformat(),
             "protocol": r["protocol"], "packets": r["packets"]} for r in rows]


def protocols(db: Database, minutes: int = 15, anchor: Optional[str] = None,
              device_id: Optional[str] = None) -> list[dict]:
    extra, params = _event_scope(device_id)
    return db.query("SELECT protocol,COUNT(*) packets,COALESCE(SUM(length),0) bytes "
                    "FROM network_events WHERE timestamp>=?" + extra +
                    " GROUP BY protocol ORDER BY packets DESC",
                    (_since(db, minutes, anchor, device_id), *params))


def top_talkers(db: Database, minutes: int = 15, limit: int = 10,
                anchor: Optional[str] = None, device_id: Optional[str] = None) -> list[dict]:
    extra, params = _event_scope(device_id)
    return db.query("SELECT src_ip,COUNT(*) packets,COALESCE(SUM(length),0) bytes,"
                    "COUNT(DISTINCT dst_ip) hosts,COUNT(DISTINCT dst_port) ports "
                    "FROM network_events WHERE timestamp>=?" + extra +
                    " GROUP BY src_ip ORDER BY packets DESC LIMIT ?",
                    (_since(db, minutes, anchor, device_id), *params, limit))


def top_ports(db: Database, minutes: int = 15, limit: int = 10,
              anchor: Optional[str] = None, device_id: Optional[str] = None) -> list[dict]:
    extra, params = _event_scope(device_id)
    return db.query("SELECT dst_port,protocol,COUNT(*) packets FROM network_events "
                    "WHERE timestamp>=? AND dst_port IS NOT NULL" + extra +
                    " GROUP BY dst_port,protocol ORDER BY packets DESC LIMIT ?",
                    (_since(db, minutes, anchor, device_id), *params, limit))


def packet_sizes(db: Database, minutes: int = 15, anchor: Optional[str] = None,
                 device_id: Optional[str] = None) -> list[dict]:
    extra, params = _event_scope(device_id)
    return db.query("SELECT (length/100)*100 AS bin,COUNT(*) packets FROM network_events "
                    "WHERE timestamp>=?" + extra + " GROUP BY bin ORDER BY bin",
                    (_since(db, minutes, anchor, device_id), *params))


def suspicious_ips(db: Database, limit: int = 10,
                   device_id: Optional[str] = None) -> list[dict]:
    out = {}
    for i in db.list_incidents(1000, device_id=device_id):
        item = out.setdefault(i["src_ip"], {"src_ip": i["src_ip"], "incidents": 0,
            "max_score": 0.0, "severity": "Low", "category": i["category"],
            "last_seen": i["updated_at"]})
        item["incidents"] += 1
        if i["threat_score"] >= item["max_score"]:
            item.update(max_score=i["threat_score"], severity=i["severity"],
                        category=i["category"])
        item["last_seen"] = max(item["last_seen"], i["updated_at"])
    return sorted(out.values(), key=lambda r: -r["max_score"])[:limit]


def severity_counts(db: Database, device_id: Optional[str] = None) -> dict:
    c = {s: 0 for s in SEVERITIES}
    sql = "SELECT severity,COUNT(*) n FROM incidents"
    params = ()
    if device_id is not None:
        sql += " WHERE device_id=?"; params = (device_id,)
    for r in db.query(sql + " GROUP BY severity", params):
        c[r["severity"]] = r["n"]
    return c


def incident_detail(db: Database, incident_id: str,
                    device_id: Optional[str] = None) -> Optional[dict]:
    inc = db.get_incident(incident_id, device_id=device_id)
    if not inc:
        return None
    score_rows = db.recent_scores(100, src_ip=inc["src_ip"], device_id=device_id)
    return {**inc, "events": db.incident_events(incident_id, 200, device_id=device_id),
            "scores": score_rows,
            "notifications": db.query("SELECT * FROM email_notifications WHERE incident_id=? ORDER BY created_at DESC",
                                      (incident_id,)),
            "actions": db.query("SELECT * FROM response_actions WHERE incident_id=? ORDER BY created_at DESC",
                                (incident_id,))}


def email_stats(db: Database, device_id: Optional[str] = None) -> dict:
    if device_id is None:
        where = ""
        params = ()
    else:
        where = " WHERE incident_id IN (SELECT incident_id FROM incidents WHERE device_id=?)"
        params = (device_id,)
    counts = {r["status"]: r["n"] for r in db.query(
        "SELECT status,COUNT(*) n FROM email_notifications" + where + " GROUP BY status", params)}
    lat = [r["latency_ms"] for r in db.query(
        "SELECT latency_ms FROM email_notifications" + where +
        (" AND" if where else " WHERE") + " status='Sent' AND latency_ms IS NOT NULL", params)]
    stats = {"samples": len(lat)}
    if lat:
        a = np.array(lat)
        stats.update(avg_ms=round(float(a.mean()), 1), p50_ms=round(float(np.percentile(a, 50)), 1),
                     p95_ms=round(float(np.percentile(a, 95)), 1), min_ms=round(float(a.min()), 1),
                     max_ms=round(float(a.max()), 1))
    return {"counts": counts, "latency": stats}


def agent_summary(db: Database, device_id: Optional[str] = None) -> list[dict]:
    if device_id is None:
        return db.query("SELECT agent,COUNT(*) actions,MAX(timestamp) last_activity,"
                        "SUM(CASE WHEN level IN ('ERROR','WARNING') THEN 1 ELSE 0 END) problems "
                        "FROM agent_activities GROUP BY agent ORDER BY agent")
    return db.query("SELECT a.agent,COUNT(*) actions,MAX(a.timestamp) last_activity,"
                    "SUM(CASE WHEN a.level IN ('ERROR','WARNING') THEN 1 ELSE 0 END) problems "
                    "FROM agent_activities a JOIN incidents i ON i.incident_id=a.incident_id "
                    "WHERE i.device_id=? GROUP BY a.agent ORDER BY a.agent", (device_id,))


def export_csv(db: Database, table: str, limit: int = 50000,
               device_id: Optional[str] = None) -> str:
    if table not in EXPORT_TABLES:
        raise ValueError("unknown table")
    params = (limit,)
    sql = f"SELECT * FROM {table}"
    if device_id is not None:
        if table in ("network_events", "threat_scores", "incidents"):
            sql += " WHERE device_id=?"
            params = (device_id, limit)
        elif table in ("email_notifications", "response_actions"):
            sql += " WHERE incident_id IN (SELECT incident_id FROM incidents WHERE device_id=?)"
            params = (device_id, limit)
        else:
            raise ValueError("this export is not device-scoped")
    rows = db.query(sql + f" ORDER BY {EXPORT_TABLES[table]} DESC LIMIT ?", params)
    buf = io.StringIO()
    pd.DataFrame(rows).to_csv(buf, index=False)
    return buf.getvalue()


def log_tail(path: str, lines: int = 200) -> list[str]:
    if not path or not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()[-lines:]

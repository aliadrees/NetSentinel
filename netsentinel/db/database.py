"""SQLite access layer. One short-lived connection per call keeps it thread-safe."""
from __future__ import annotations

import json
import logging
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

SEVERITIES = ("Low", "Medium", "High", "Critical")

from netsentinel.schemas import NetworkEvent, new_id, utcnow_iso

log = logging.getLogger(__name__)
SCHEMA_PATH = Path(__file__).with_name("schema.sql")
MFA_SCHEMA_PATH = Path(__file__).with_name("mfa_schema.sql")     # USB + face auth tables (additive)


class Database:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as c:
            c.execute("PRAGMA journal_mode = WAL")
            c.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            self._ensure_column(c, "email_notifications", "severity", "TEXT")  # added after Phase 1
            c.executescript(MFA_SCHEMA_PATH.read_text(encoding="utf-8"))      # MFA tables (idempotent)
            self._migrate_auth_attempts_fingerprint_stage(c)

    @staticmethod
    def _migrate_auth_attempts_fingerprint_stage(c: sqlite3.Connection) -> None:
        row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='auth_attempts'").fetchone()
        sql = (row[0] or "") if row else ""
        if not row or "fingerprint" in sql:
            return
        # SQLite cannot alter a CHECK constraint in place. Rebuild this append-only audit table
        # transactionally while preserving all existing rows and indexes.
        c.execute("ALTER TABLE auth_attempts RENAME TO auth_attempts_legacy")
        c.execute("""CREATE TABLE auth_attempts (
            attempt_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            username TEXT,
            device_id TEXT,
            client TEXT,
            stage TEXT NOT NULL CHECK (stage IN ('usb','face','liveness','fingerprint','session','recovery','enroll','config')),
            result TEXT NOT NULL CHECK (result IN ('success','failure','cancelled','info')),
            reason TEXT,
            details TEXT
        )""")
        c.execute("""INSERT INTO auth_attempts
            (attempt_id,timestamp,username,device_id,client,stage,result,reason,details)
            SELECT attempt_id,timestamp,username,device_id,client,stage,result,reason,details
            FROM auth_attempts_legacy""")
        c.execute("DROP TABLE auth_attempts_legacy")
        c.execute("CREATE INDEX IF NOT EXISTS idx_attempts_ts ON auth_attempts(timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_attempts_client ON auth_attempts(client, timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_attempts_dev ON auth_attempts(device_id, timestamp)")

    @staticmethod
    def _ensure_column(c: sqlite3.Connection, table: str, column: str, decl: str) -> None:
        cols = {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")

    # ---- generic helpers ----
    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self.connect() as c:
            return [dict(r) for r in c.execute(sql, tuple(params)).fetchall()]

    def execute(self, sql: str, params: Iterable[Any] = ()) -> None:
        with self.connect() as c:
            c.execute(sql, tuple(params))

    # ---- network events ----
    def insert_events(self, events: list[NetworkEvent]) -> int:
        if not events:
            return 0
        rows = [
            (e.event_id, e.timestamp, e.src_ip, e.dst_ip, e.src_port, e.dst_port,
             e.protocol, e.tcp_flags, e.length, e.ttl, e.iface)
            for e in events
        ]
        with self.connect() as c:
            c.executemany(
                "INSERT OR IGNORE INTO network_events VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows
            )
        return len(rows)

   
    def recent_events(self, limit: int = 200) -> list[dict]:
        return self.query(
            """
            SELECT *
            FROM network_events
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,)
        )

    def recent_events_since(self, seconds: int = 60) -> list[dict]:
        return self.query(
            """
            SELECT *
            FROM network_events
            WHERE timestamp >= strftime(
                '%Y-%m-%dT%H:%M:%f',
                'now',
                ?
            )
            ORDER BY timestamp DESC
            """,
            (f"-{seconds} seconds",)
        )

    def count_events(self) -> int:
        return self.query("SELECT COUNT(*) AS n FROM network_events")[0]["n"]

    # ---- agent activity / audit / settings ----
    def log_activity(self, agent: str, action: str, level: str = "INFO",
                     incident_id: Optional[str] = None, details: Optional[dict] = None) -> str:
        aid = new_id("ACT")
        self.execute(
            "INSERT INTO agent_activities VALUES (?,?,?,?,?,?,?)",
            (aid, utcnow_iso(), agent, action, level, incident_id,
             json.dumps(details) if details else None),
        )
        return aid

    def audit(self, actor: str, action: str, target: Optional[str] = None,
              details: Optional[dict] = None) -> str:
        uid = new_id("AUD")
        self.execute(
            "INSERT INTO audit_log VALUES (?,?,?,?,?,?)",
            (uid, utcnow_iso(), actor, action, target, json.dumps(details) if details else None),
        )
        return uid

    def set_setting(self, key: str, value: Any) -> None:
        self.execute(
            "INSERT INTO system_settings VALUES (?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, json.dumps(value), utcnow_iso()),
        )

    def get_setting(self, key: str, default: Any = None) -> Any:
        rows = self.query("SELECT value FROM system_settings WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    # ---- generic row helpers (table/column names are code constants, never user input) ----
    def insert(self, table: str, row: dict) -> None:
        cols = ",".join(row)
        marks = ",".join("?" for _ in row)
        self.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", list(row.values()))

    def update(self, table: str, key_col: str, key: str, fields: dict) -> None:
        if not fields:
            return
        sets = ",".join(f"{k}=?" for k in fields)
        self.execute(f"UPDATE {table} SET {sets} WHERE {key_col}=?", [*fields.values(), key])

    # ---- threat scores ----
    def insert_threat_score(self, det: dict) -> str:
        sid = new_id("SCR")
        self.insert("threat_scores", {
            "score_id": sid, "timestamp": utcnow_iso(), "src_ip": det["src_ip"],
            "detector": det["detector"], "category": det["category"], "score": float(det["score"]),
            "window_start": det.get("window_start"), "window_end": det.get("window_end"),
            "details": json.dumps(det.get("details") or {}, default=str),
        })
        return sid

    def recent_scores(self, limit: int = 200, src_ip: Optional[str] = None, since: Optional[str] = None) -> list[dict]:
        sql, p = "SELECT * FROM threat_scores WHERE 1=1", []
        if src_ip:
            sql += " AND src_ip=?"; p.append(src_ip)
        if since:
            sql += " AND timestamp>=?"; p.append(since)
        rows = self.query(sql + " ORDER BY timestamp DESC LIMIT ?", [*p, limit])
        for r in rows:
            r["details"] = json.loads(r["details"]) if r["details"] else {}
        return rows

    # ---- incidents ----
    _INC_JSON = ("confirmed_evidence", "suspected_indicators")

    def _dec_incident(self, r: dict) -> dict:
        for k in self._INC_JSON:
            r[k] = json.loads(r[k]) if r.get(k) else []
        return r

    def insert_incident(self, inc: dict) -> None:
        row = dict(inc)
        for k in self._INC_JSON:
            row[k] = json.dumps(row.get(k) or [])
        self.insert("incidents", row)

    def update_incident(self, incident_id: str, fields: dict) -> None:
        f = dict(fields)
        for k in self._INC_JSON:
            if k in f:
                f[k] = json.dumps(f[k] or [])
        f["updated_at"] = utcnow_iso()
        self.update("incidents", "incident_id", incident_id, f)

    def get_incident(self, incident_id: str) -> Optional[dict]:
        rows = self.query("SELECT * FROM incidents WHERE incident_id=?", (incident_id,))
        return self._dec_incident(rows[0]) if rows else None

    def list_incidents(self, limit: int = 200, status: Optional[str] = None,
                       severity: Optional[str] = None) -> list[dict]:
        sql, p = "SELECT * FROM incidents WHERE 1=1", []
        if status:
            sql += " AND status=?"; p.append(status)
        if severity:
            sql += " AND severity=?"; p.append(severity)
        rows = self.query(sql + " ORDER BY created_at DESC LIMIT ?", [*p, limit])
        return [self._dec_incident(r) for r in rows]

    def find_open_incident(self, src_ip: str, since_iso: str) -> Optional[dict]:
        rows = self.query(
            "SELECT * FROM incidents WHERE src_ip=? AND status IN ('Open','Investigating') "
            "AND updated_at>=? ORDER BY updated_at DESC LIMIT 1", (src_ip, since_iso))
        return self._dec_incident(rows[0]) if rows else None

    def link_events(self, incident_id: str, event_ids: list[str]) -> int:
        """Link only events that exist in network_events (FK-safe)."""
        n = 0
        with self.connect() as c:
            for i in range(0, len(event_ids), 500):
                chunk = event_ids[i:i + 500]
                marks = ",".join("?" for _ in chunk)
                cur = c.execute(
                    f"INSERT OR IGNORE INTO incident_events (incident_id, event_id) "
                    f"SELECT ?, event_id FROM network_events WHERE event_id IN ({marks})",
                    [incident_id, *chunk])
                n += cur.rowcount
        return n

    def incident_events(self, incident_id: str, limit: int = 200) -> list[dict]:
        return self.query(
            "SELECT e.* FROM incident_events ie JOIN network_events e ON e.event_id=ie.event_id "
            "WHERE ie.incident_id=? ORDER BY e.timestamp LIMIT ?", (incident_id, limit))

    # ---- email notifications ----
    def list_notifications(self, limit: int = 200) -> list[dict]:
        return self.query("SELECT * FROM email_notifications ORDER BY created_at DESC LIMIT ?", (limit,))

    # ---- response actions ----
    def get_action(self, action_id: str) -> Optional[dict]:
        rows = self.query("SELECT * FROM response_actions WHERE action_id=?", (action_id,))
        return rows[0] if rows else None

    def list_actions(self, limit: int = 200, status: Optional[str] = None) -> list[dict]:
        if status:
            return self.query("SELECT * FROM response_actions WHERE status=? ORDER BY created_at DESC LIMIT ?",
                              (status, limit))
        return self.query("SELECT * FROM response_actions ORDER BY created_at DESC LIMIT ?", (limit,))

    # ---- logs ----
    def recent_activities(self, limit: int = 200, agent: Optional[str] = None) -> list[dict]:
        if agent:
            rows = self.query("SELECT * FROM agent_activities WHERE agent=? ORDER BY timestamp DESC LIMIT ?",
                              (agent, limit))
        else:
            rows = self.query("SELECT * FROM agent_activities ORDER BY timestamp DESC LIMIT ?", (limit,))
        for r in rows:
            r["details"] = json.loads(r["details"]) if r["details"] else {}
        return rows

    def recent_audit(self, limit: int = 200) -> list[dict]:
        rows = self.query("SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?", (limit,))
        for r in rows:
            r["details"] = json.loads(r["details"]) if r["details"] else {}
        return rows

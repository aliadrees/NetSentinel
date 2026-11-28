"""Agent 6: File Integrity Monitoring (FIM).

Watches files/folders you configure (NS_FIM_PATHS or the dashboard "File Integrity" page) and e-mails the
administrator when a file is CREATED, MODIFIED (content hash changed), DELETED, RENAMED/MOVED or has its
permissions changed - including in sub-folders.

How it works (cross-platform, no extra dependency):
  * A baseline (SHA-256, size, mtime, mode) of every watched file is stored in SQLite.
  * Every NS_FIM_INTERVAL seconds the tree is re-scanned. Files whose size/mtime changed are re-hashed;
    every NS_FIM_FULL_HASH_SECONDS ALL files are re-hashed, which catches tampering that preserves mtime.
  * The first scan of a newly added path only creates the baseline (no alerts).
  * Changes are stored in `fim_events` and e-mailed as ONE digest per scan (rate-limited by
    NS_FIM_EMAIL_MIN_GAP) so that a busy folder can never flood the mailbox.

Honest limits: polling sees the state at scan time (a file created and deleted between two scans is missed);
the agent cannot tell WHICH user/process changed a file (that needs OS auditing); the NetSentinel database,
logs and *.pyc files are excluded by default.
"""
from __future__ import annotations

import fnmatch
import hashlib
import html
import json
import os
import socket
import threading
import time
from typing import Optional

from netsentinel.agents.base import BaseAgent
from netsentinel.agents.investigator import sev_rank
from netsentinel.config import Settings
from netsentinel.db.database import Database
from netsentinel.schemas import new_id, utcnow_iso

SENSITIVE_EXT = {".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".py", ".sh", ".msi", ".scr", ".lnk",
                 ".jar", ".env", ".ini", ".conf", ".cfg", ".config", ".yml", ".yaml", ".key", ".pem", ".pfx", ".htaccess"}
SENSITIVE_NAMES = {".env", "hosts", "authorized_keys", "sudoers", "passwd", "shadow", "web.config", "id_rsa"}
MASS_CHANGE = 20                      # this many changes in one scan -> everything Critical (ransomware-like burst)
SETTLE_SECONDS = 1.0                  # a file modified in the last second may still be mid-write: look again next scan
SEV_COLOR = {"Low": "#3fb68b", "Medium": "#e8b931", "High": "#ee7b30", "Critical": "#e5484d"}


def is_sensitive(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name in SENSITIVE_NAMES or os.path.splitext(name)[1] in SENSITIVE_EXT


def severity_for(change: str, path: str, old_path: Optional[str] = None) -> str:
    sens = is_sensitive(path)
    if change == "deleted":
        return "High"
    if change == "modified":
        return "High" if sens else "Medium"
    if change == "created":
        return "Medium" if sens else "Low"
    if change == "renamed":
        return "High" if sens and old_path and not is_sensitive(old_path) else "Medium"
    return "Medium"                                           # permissions


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def render_digest(changes: list[dict], host: str) -> tuple[str, str, str]:
    top = max(changes, key=lambda c: sev_rank(c["severity"]))["severity"]
    subject = f"[NetSentinel][FILE CHANGE][{top.upper()}] {len(changes)} change(s) detected on {host}"
    lines = []
    for c in changes:
        line = f"[{c['severity']}] {c['change_type'].upper()}: {c['path']}"
        if c.get("old_path"):
            line += f"  (was: {c['old_path']})"
        if c["change_type"] == "modified":
            line += f"\n      size {c['old_size']} -> {c['new_size']} bytes, sha256 {c['old_sha256'][:12]}... -> {c['new_sha256'][:12]}..."
        lines.append(line)
    text = "\n".join([f"NetSentinel file integrity alert - host {host}", f"Time: {utcnow_iso()[:19].replace('T', ' ')} UTC", "",
                      *lines, "",
                      "NetSentinel cannot tell which user or process made the change. If this was not you, investigate the",
                      "machine. Open the dashboard > File Integrity for the full history."])
    e = html.escape
    trs = "".join(
        f'<tr><td style="padding:6px 10px"><span style="background:{SEV_COLOR.get(c["severity"], "#888")};color:#0b1220;'
        f'border-radius:3px;padding:1px 8px;font-size:12px">{e(c["severity"])}</span></td>'
        f'<td style="padding:6px 10px;color:#e6edf5">{e(c["change_type"].upper())}</td>'
        f'<td style="padding:6px 10px;color:#e6edf5;font-family:Consolas,monospace;word-break:break-all">{e(c["path"])}'
        + (f'<br><span style="color:#8a97a8">was: {e(c["old_path"])}</span>' if c.get("old_path") else "")
        + (f'<br><span style="color:#8a97a8">{c["old_size"]} &rarr; {c["new_size"]} bytes</span>' if c["change_type"] == "modified" else "")
        + "</td></tr>" for c in changes)
    page = f"""<!doctype html><html><body style="margin:0;background:#0b1220;font-family:Segoe UI,Arial,sans-serif">
<div style="max-width:760px;margin:0 auto;padding:20px"><div style="background:#111b2e;border:1px solid #22314d;
border-left:6px solid {SEV_COLOR.get(top, '#888')};border-radius:8px">
<div style="padding:16px 20px;border-bottom:1px solid #22314d"><div style="color:#8a97a8;font-size:12px">NetSentinel File Integrity Alert</div>
<div style="color:#fff;font-size:20px;font-weight:600;margin-top:4px">{len(changes)} change(s) on {e(host)}</div></div>
<table style="width:100%;border-collapse:collapse;font-size:14px">{trs}</table>
<div style="padding:12px 20px;border-top:1px solid #22314d;color:#8a97a8;font-size:12px">
NetSentinel cannot tell which user or process made the change. If this was not you, investigate the machine.</div>
</div></div></body></html>"""
    return subject, text, page


class FileIntegrityAgent(BaseAgent):
    name = "file_integrity"

    def __init__(self, db: Database, settings: Settings, emailer=None):
        super().__init__(db)
        self.s = settings
        self.emailer = emailer
        self.host = socket.gethostname()
        self._thread: Optional[threading.Thread] = None
        self._scan_lock = threading.Lock()
        self._pending: list[dict] = []          # changes waiting to be e-mailed
        self._last_mail = 0.0
        self.stats = {"scans": 0, "changes": 0, "files_watched": 0, "last_scan": None, "last_error": None,
                      "emails_sent": 0, "emails_failed": 0}

    # ------------------------------------------------------------------ helpers
    def roots(self) -> list[str]:
        seen, out = set(), []
        for p in self.s.fim_paths:
            ap = os.path.normcase(os.path.abspath(os.path.expanduser(p)))
            if ap not in seen:
                seen.add(ap)
                out.append(os.path.abspath(os.path.expanduser(p)))
        return out

    def _excluded(self, name: str) -> bool:
        return any(fnmatch.fnmatch(name, pat) for pat in self.s.fim_exclude)

    def _walk(self, root: str) -> dict[str, tuple[int, int, int]]:
        """path -> (size, mtime_ns, mode) for every regular, non-excluded file under root."""
        found: dict[str, tuple[int, int, int]] = {}
        if os.path.isfile(root):
            try:
                st = os.stat(root)
                found[root] = (st.st_size, st.st_mtime_ns, st.st_mode & 0o7777)
            except OSError:
                pass
            return found
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if not self._excluded(d)]
            for fn in filenames:
                if self._excluded(fn):
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(full):
                        continue
                    st = os.stat(full)
                except OSError:
                    continue
                found[full] = (st.st_size, st.st_mtime_ns, st.st_mode & 0o7777)
                if len(found) >= self.s.fim_max_files:
                    self.stats["last_error"] = f"watch limit of {self.s.fim_max_files} files reached under {root}"
                    return found
        return found

    # ------------------------------------------------------------------ scanning
    def scan_once(self) -> list[dict]:
        """Scan every watched root once. Returns the list of changes found (also stored and e-mailed)."""
        with self._scan_lock:
            roots = self.roots()
            initialised = set(self.db.get_setting("fim_roots_initialized", []) or [])
            self._drop_unwatched(roots, initialised)
            changes: list[dict] = []
            total = 0
            for root in roots:
                total_ref = [0]
                changes += self._scan_root(root, root in initialised, total_ref)
                total += total_ref[0]
                initialised.add(root)
            self.db.set_setting("fim_roots_initialized", sorted(initialised & set(roots)))
            if len(changes) >= MASS_CHANGE:
                for c in changes:
                    c["severity"] = "Critical"
                    c["details"] = {**(c.get("details") or {}), "mass_change": len(changes)}
            if changes:
                self._store(changes)
                self._pending.extend(changes)
                self.stats["changes"] += len(changes)
            self.stats.update(scans=self.stats["scans"] + 1, files_watched=total, last_scan=utcnow_iso())
            self._flush_email()
            return changes

    def _drop_unwatched(self, roots: list[str], initialised: set) -> None:
        for r in [r for r in initialised if r not in roots]:
            self.db.execute("DELETE FROM fim_baseline WHERE root=?", (r,))
            initialised.discard(r)

    def _scan_root(self, root: str, has_baseline: bool, total_ref: list) -> list[dict]:
        now = time.time()
        current = self._walk(root)
        total_ref[0] = len(current)
        base = {r["path"]: r for r in self.db.query("SELECT * FROM fim_baseline WHERE root=?", (root,))}
        upserts: list[tuple] = []
        removed: list[str] = []
        created: dict[str, dict] = {}
        modified: list[dict] = []
        deleted: dict[str, dict] = {}

        for path, (size, mtime_ns, mode) in current.items():
            b = base.get(path)
            fresh = (now - mtime_ns / 1e9) < SETTLE_SECONDS and has_baseline
            if b is None:
                if fresh:
                    continue                           # still being written: pick it up next scan
                digest = self._hash(path)
                if digest is None:
                    continue
                upserts.append((path, root, digest, size, mtime_ns, mode, now))
                if has_baseline:
                    created[path] = {"path": path, "new_sha256": digest, "new_size": size}
                continue
            stat_changed = (b["size"] != size) or (b["mtime_ns"] != mtime_ns)
            due = (now - b["hashed_at"]) >= self.s.fim_full_hash_seconds
            if stat_changed or due:
                if fresh and stat_changed:
                    continue
                digest = self._hash(path)
                if digest is None:
                    continue
                if digest != b["sha256"]:
                    modified.append({"path": path, "change_type": "modified", "old_sha256": b["sha256"], "new_sha256": digest,
                                     "old_size": b["size"], "new_size": size,
                                     "details": {"mtime_preserved": b["mtime_ns"] == mtime_ns}})
                upserts.append((path, root, digest, size, mtime_ns, mode, now))
            elif b["mode"] is not None and b["mode"] != mode and os.name != "nt":
                modified.append({"path": path, "change_type": "permissions", "old_sha256": b["sha256"], "new_sha256": b["sha256"],
                                 "old_size": b["size"], "new_size": size,
                                 "details": {"old_mode": oct(b["mode"]), "new_mode": oct(mode)}})
                upserts.append((path, root, b["sha256"], size, mtime_ns, mode, b["hashed_at"]))

        for path, b in base.items():
            if path not in current:
                deleted[path] = {"path": path, "old_sha256": b["sha256"], "old_size": b["size"]}
                removed.append(path)

        changes = list(modified)
        # a deleted + created pair with identical content is a rename/move
        by_hash: dict[str, list[str]] = {}
        for p, d in deleted.items():
            by_hash.setdefault(d["old_sha256"], []).append(p)
        for path, c in list(created.items()):
            olds = by_hash.get(c["new_sha256"], [])
            if len(olds) == 1:
                old = olds[0]
                changes.append({"path": path, "change_type": "renamed", "old_path": old, "old_sha256": c["new_sha256"],
                                "new_sha256": c["new_sha256"], "old_size": deleted[old]["old_size"], "new_size": c["new_size"]})
                del deleted[old]
                del created[path]
                by_hash[c["new_sha256"]] = []
        changes += [{"path": p, "change_type": "created", "old_sha256": None, "old_size": None, **c} for p, c in created.items()]
        changes += [{"path": p, "change_type": "deleted", "new_sha256": None, "new_size": None, **d} for p, d in deleted.items()]
        for c in changes:
            c["severity"] = severity_for(c["change_type"], c["path"], c.get("old_path"))

        with self.db.connect() as conn:
            if removed:
                conn.executemany("DELETE FROM fim_baseline WHERE path=?", [(p,) for p in removed])
            if upserts:
                conn.executemany("INSERT INTO fim_baseline VALUES (?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET "
                                 "root=excluded.root, sha256=excluded.sha256, size=excluded.size, mtime_ns=excluded.mtime_ns, "
                                 "mode=excluded.mode, hashed_at=excluded.hashed_at", upserts)
        if not has_baseline:
            self.activity("baseline_created", root=root, files=len(upserts))
        return changes

    def _hash(self, path: str) -> Optional[str]:
        try:
            return sha256_file(path)
        except OSError as ex:                          # locked / permission denied / vanished: retry next scan
            self.stats["last_error"] = f"{type(ex).__name__}: {path}"
            return None

    # ------------------------------------------------------------------ storage + e-mail
    def _store(self, changes: list[dict]) -> None:
        ts = utcnow_iso()
        for c in changes:
            c["event_id"] = new_id("FIM")
            c["timestamp"] = ts
            c["email_status"] = "Pending"
        with self.db.connect() as conn:
            conn.executemany(
                "INSERT INTO fim_events (event_id,timestamp,path,change_type,severity,old_sha256,new_sha256,old_size,new_size,"
                "old_path,email_status,details) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                [(c["event_id"], ts, c["path"], c["change_type"], c["severity"], c.get("old_sha256"), c.get("new_sha256"),
                  c.get("old_size"), c.get("new_size"), c.get("old_path"), "Pending",
                  json.dumps(c["details"]) if c.get("details") else None) for c in changes])
        for c in changes:
            self.activity("file_" + c["change_type"], "WARNING" if sev_rank(c["severity"]) >= 2 else "INFO",
                          path=c["path"], severity=c["severity"])

    def _set_email_status(self, ids: list[str], status: str) -> None:
        with self.db.connect() as conn:
            conn.executemany("UPDATE fim_events SET email_status=? WHERE event_id=?", [(status, i) for i in ids])

    def _flush_email(self, force: bool = False) -> None:
        if not self._pending:
            return
        minimum = sev_rank(self.s.fim_alert_min_severity)
        low = [c for c in self._pending if sev_rank(c["severity"]) < minimum]
        if low:
            self._set_email_status([c["event_id"] for c in low], "Below threshold")
        due = [c for c in self._pending if sev_rank(c["severity"]) >= minimum]
        self._pending = due
        if not due:
            return
        if not force and time.time() - self._last_mail < self.s.fim_email_min_gap_seconds:
            return                                      # rate limit: keep them for the next digest
        ids = [c["event_id"] for c in due]
        if not (self.emailer and self.s.email_configured):
            self._set_email_status(ids, "NotConfigured")
            self.activity("fim_email_not_configured", "WARNING", changes=len(due))
            self._pending = []
            return
        subject, text, page = render_digest(sorted(due, key=lambda c: -sev_rank(c["severity"])), self.host)
        err = self.emailer.send_custom(subject, text, page)
        self._last_mail = time.time()
        self._pending = []
        if err is None:
            self._set_email_status(ids, "Sent")
            self.stats["emails_sent"] += 1
            self.activity("fim_email_sent", changes=len(due), recipient=self.s.admin_email)
        else:
            self._set_email_status(ids, "Failed")
            self.stats["emails_failed"] += 1
            self.activity("fim_email_failed", "ERROR", error=err, changes=len(due))

    # ------------------------------------------------------------------ queries
    def recent(self, limit: int = 200) -> list[dict]:
        rows = self.db.query("SELECT * FROM fim_events ORDER BY timestamp DESC LIMIT ?", (limit,))
        for r in rows:
            r["details"] = json.loads(r["details"]) if r["details"] else {}
        return rows

    # ------------------------------------------------------------------ lifecycle
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                if self.s.fim_paths:
                    self.scan_once()
            except Exception:
                self.log.exception("file integrity scan failed")
                self.stats["last_error"] = "scan failed (see log)"
            self._stop.wait(max(2, self.s.fim_interval_seconds))

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="ns-fim", daemon=True)
        self._thread.start()
        self.activity("fim_agent_started", paths=self.roots(), interval_s=self.s.fim_interval_seconds)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def snapshot(self) -> dict:
        return {**self.stats, "paths": self.roots(), "pending_email": len(self._pending),
                "email_configured": self.s.email_configured}

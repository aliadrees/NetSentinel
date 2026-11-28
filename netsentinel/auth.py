"""Dashboard authentication: users with scrypt-hashed passwords, brute-force lockout, audit trail.

Passwords are never stored or logged in plain text. Hash format: scrypt$<n>$<r>$<p>$<salt_hex>$<hash_hex>.
The first administrator is created on first start from NS_ADMIN_USER / NS_ADMIN_PASSWORD, or - if no
password is configured - with a random one that is printed ONCE to the console and must be changed.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time
from typing import Callable, Optional

from netsentinel.db.database import Database
from netsentinel.schemas import utcnow_iso

log = logging.getLogger("auth")

_N, _R, _P = 2 ** 14, 8, 1
MIN_PASSWORD_LEN = 8
USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")
# A fixed dummy hash so that "unknown user" takes as long as "wrong password" (no user enumeration by timing)
_DUMMY = None


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${h.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        h = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                           dklen=len(bytes.fromhex(digest)))
        return hmac.compare_digest(h, bytes.fromhex(digest))
    except Exception:
        return False


def password_problem(password: str) -> Optional[str]:
    if len(password) < MIN_PASSWORD_LEN:
        return f"password must be at least {MIN_PASSWORD_LEN} characters"
    if password.lower() == password or password.upper() == password or not any(c.isdigit() for c in password):
        return "password needs upper-case, lower-case letters and at least one digit"
    return None


class AuthService:
    """Users live in SQLite; sessions are opaque random tokens kept in memory (cleared on restart)."""

    def __init__(self, db: Database, max_failures: int = 5, lockout_seconds: int = 300,
                 session_seconds: int = 1800, on_lockout: Optional[Callable[[str, str], None]] = None,
                 absolute_session_seconds: int = 12 * 3600):
        self.db = db
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self.session_seconds = session_seconds
        self.absolute_session_seconds = absolute_session_seconds    # hard cap, however active the session is
        self.on_lockout = on_lockout                      # (username, client) -> e-mail the admin
        self._lock = threading.Lock()
        self._sessions: dict[str, dict] = {}
        global _DUMMY
        if _DUMMY is None:
            _DUMMY = hash_password(secrets.token_hex(8))

    # ------------------------------------------------------------------ users
    def user_count(self) -> int:
        return self.db.query("SELECT COUNT(*) n FROM users")[0]["n"]

    def get_user(self, username: str) -> Optional[dict]:
        rows = self.db.query("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,))
        return rows[0] if rows else None

    def list_users(self) -> list[dict]:
        return self.db.query("SELECT username, role, created_at, last_login, disabled FROM users ORDER BY username")

    def create_user(self, username: str, password: str, role: str = "admin", actor: str = "system") -> None:
        if not USERNAME_RE.fullmatch(username):
            raise ValueError("username must be 3-32 characters: letters, digits, . _ -")
        if role not in ("admin", "analyst"):
            raise ValueError("role must be admin or analyst")
        problem = password_problem(password)
        if problem:
            raise ValueError(problem)
        if self.get_user(username):
            raise ValueError("user already exists")
        self.db.insert("users", {"username": username, "password_hash": hash_password(password), "role": role,
                                 "created_at": utcnow_iso(), "failed_attempts": 0, "disabled": 0,
                                 "must_change_password": 0})
        self.db.audit(actor, "user.created", username, {"role": role})

    def set_password(self, username: str, new_password: str, actor: str) -> None:
        problem = password_problem(new_password)
        if problem:
            raise ValueError(problem)
        if not self.get_user(username):
            raise ValueError("unknown user")
        self.db.execute("UPDATE users SET password_hash=?, must_change_password=0, failed_attempts=0, locked_until=NULL "
                        "WHERE username=? COLLATE NOCASE", (hash_password(new_password), username))
        self.db.audit(actor, "user.password_changed", username)
        self.revoke_user_sessions(username)

    def ensure_initial_admin(self) -> Optional[str]:
        """Create the first admin if there are no users. Returns a generated password (shown once) or None."""
        if self.user_count():
            return None
        username = os.getenv("NS_ADMIN_USER", "admin").strip() or "admin"
        configured = os.getenv("NS_ADMIN_PASSWORD", "")
        generated = None
        if configured and password_problem(configured) is None:
            password = configured
        else:
            if configured:
                log.warning("NS_ADMIN_PASSWORD is too weak and was ignored; generating a random password")
            generated = password = "Ns-" + secrets.token_urlsafe(12) + "9a"
        self.create_user(username, password, "admin", actor="system")
        if generated:
            self.db.execute("UPDATE users SET must_change_password=1 WHERE username=?", (username,))
        self.db.audit("system", "auth.initial_admin_created", username, {"generated_password": bool(generated)})
        return f"{username} / {generated}" if generated else None

    # ------------------------------------------------------------------ login / sessions
    def login(self, username: str, password: str, client: str = "unknown") -> dict:
        """Returns {"ok": True, "token", "username", "role", "must_change_password"} or {"ok": False, "error"}."""
        username = (username or "").strip()
        user = self.get_user(username) if USERNAME_RE.fullmatch(username) else None
        now = time.time()
        if user and user["locked_until"] and float(user["locked_until"]) > now:
            wait = int(float(user["locked_until"]) - now) + 1
            verify_password(password, _DUMMY)
            self.db.audit(username, "auth.login_blocked_locked", client)
            return {"ok": False, "error": f"account locked after too many failed attempts; try again in {wait} s"}
        good = verify_password(password, user["password_hash"] if user else _DUMMY) and user is not None
        if not good or user["disabled"]:
            self._record_failure(user, username, client)
            return {"ok": False, "error": "invalid username or password"}
        self.db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL, last_login=? WHERE username=? COLLATE NOCASE",
                        (utcnow_iso(), user["username"]))
        self.db.audit(user["username"], "auth.login_success", client)
        return self._new_session(user, now)

    def _new_session(self, user: dict, now: float) -> dict:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[token] = {"username": user["username"], "role": user["role"], "last": now, "born": now}
        return {"ok": True, "token": token, "username": user["username"], "role": user["role"],
                "must_change_password": bool(user["must_change_password"])}

    def issue_session(self, username: str, client: str = "unknown", method: str = "usb+face") -> dict:
        """Create a session for a user whose identity was ALREADY proven by another mechanism (USB + face, or
        password + recovery code). Callers must have completed every required factor."""
        user = self.get_user(username)
        if not user or user["disabled"]:
            return {"ok": False, "error": "account unavailable"}
        self.db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL, last_login=? WHERE username=? COLLATE NOCASE",
                        (utcnow_iso(), user["username"]))
        self.db.audit(user["username"], "auth.login_success", client, {"method": method})
        return self._new_session(user, time.time())

    def verify_current(self, username: str, password: str) -> bool:
        """Check a password without creating a session (used by change-password)."""
        user = self.get_user(username)
        return verify_password(password, user["password_hash"] if user else _DUMMY) and user is not None

    def _record_failure(self, user: Optional[dict], username: str, client: str) -> None:
        self.db.audit(username[:40] or "(empty)", "auth.login_failed", client, {"known_user": bool(user)})
        if not user:
            return
        failures = int(user["failed_attempts"] or 0) + 1
        locked = None
        if failures >= self.max_failures:
            locked, failures = time.time() + self.lockout_seconds, 0
            self.db.audit(user["username"], "auth.account_locked", client, {"seconds": self.lockout_seconds})
            if self.on_lockout:
                try:
                    self.on_lockout(user["username"], client)
                except Exception:
                    log.exception("lockout notification failed")
        self.db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE username=? COLLATE NOCASE",
                        (failures, locked, user["username"]))

    def session(self, token: Optional[str]) -> Optional[dict]:
        """Validate a token (sliding expiry). Returns {"username", "role"} or None."""
        if not token:
            return None
        now = time.time()
        with self._lock:
            s = self._sessions.get(token)
            if not s:
                return None
            if now - s["last"] > self.session_seconds or now - s.get("born", now) > self.absolute_session_seconds:
                del self._sessions[token]
                return None
            s["last"] = now
            username = s["username"]
        user = self.get_user(username)
        if not user or user["disabled"]:
            self.logout(token)
            return None
        return {"username": user["username"], "role": user["role"],
                "must_change_password": bool(user["must_change_password"])}

    def logout(self, token: Optional[str]) -> None:
        with self._lock:
            s = self._sessions.pop(token or "", None)
        if s:
            self.db.audit(s["username"], "auth.logout")

    def revoke_user_sessions(self, username: str) -> None:
        with self._lock:
            for t in [t for t, s in self._sessions.items() if s["username"].lower() == username.lower()]:
                del self._sessions[t]

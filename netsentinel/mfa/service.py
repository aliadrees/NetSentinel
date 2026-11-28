"""USB + face two-factor service: registration, enrollment, the login state machine, recovery, rate limiting.

Login = (1) a registered, non-revoked USB key proves possession by signing a fresh server challenge (PIN-unlocked
Ed25519 key, bound to the volume serial), then (2) the webcam starts and a face match + basic liveness must pass,
while the USB stays inserted. Only when BOTH pass does AuthService issue a normal NetSentinel session.
Honest limits: the private key is decrypted in this process (a plain USB stick is not a smart card), so the PIN is what
protects a stolen stick; face liveness is heuristic (see liveness.py).
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

import numpy as np

from netsentinel.mfa import crypto, face as facemod, fingerprint, liveness, usb as usbmod
from netsentinel.mfa.camera import CameraDisconnected, CameraError, CameraNotFound, CameraService
from netsentinel.mfa.face import FaceModelsMissing
from netsentinel.schemas import new_id, utcnow_iso

log = logging.getLogger("mfa")

CONFIG_DEFAULTS: dict[str, Any] = {
    "enabled": False,               # off until an admin configures a policy
    "required_factors": ["usb", "pin", "face"],
    "face_threshold": facemod.DEFAULT_THRESHOLD,
    "liveness_required": True,
    "max_failures": 5,
    "lockout_seconds": 300,
    "ticket_ttl": 120,
    "face_timeout": 30,
}
CONFIG_RANGES = {"face_threshold": (0.2, 0.9), "max_failures": (3, 20), "lockout_seconds": (30, 86400),
                 "ticket_ttl": (30, 600), "face_timeout": (10, 120)}
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
TERMINAL = {"success", "failed", "cancelled"}
NAME_RE = re.compile(r"[\w .,'()\-]{1,64}")
ENROLL_POSES = ["front", "front", "front", "left", "right"]


class MfaError(Exception):
    """User-presentable error."""


@dataclass
class Ticket:
    id: str
    client: str
    drive: usbmod.Drive
    device: dict
    challenge: bytes
    created: float
    expires: float
    state: str = "usb_pin"
    prompt: str = "Enter the PIN for this USB key"
    reason: Optional[str] = None
    pin_tries: int = 0
    claimed: bool = False
    progress: dict = field(default_factory=lambda: {"frames": 0, "matched": 0})
    cancel: threading.Event = field(default_factory=threading.Event)
    required_factors: tuple[str, ...] = ("usb", "pin", "face")
    face_threshold: float = facemod.DEFAULT_THRESHOLD
    liveness_required: bool = True


def _iso_ago(seconds: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="microseconds")


def _annotate(frame, face, prompt: str, ok: bool):
    try:
        import cv2
        out = frame.copy()
        col = (80, 200, 120) if ok else (60, 160, 240)
        if face is not None:
            x, y, w, h = face.box
            cv2.rectangle(out, (x, y), (x + w, y + h), col, 2)
        cv2.putText(out, prompt[:60], (10, 24), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2, cv2.LINE_AA)
        return out
    except Exception:
        return frame


class MfaService:
    def __init__(self, db, settings, auth, usb_monitor: Optional[usbmod.UsbMonitor] = None,
                 camera: Optional[CameraService] = None, engine=None, secretbox: Optional[crypto.SecretBox] = None,
                 on_recovery_used: Optional[Callable[[str, str], None]] = None):
        self.db, self.s, self.auth = db, settings, auth
        self.on_recovery_used = on_recovery_used
        self.usb = usb_monitor or usbmod.UsbMonitor(interval=float(getattr(settings, "usb_poll_interval", 1.0)))
        self.usb.on_change = self._on_usb_change
        self.camera = camera or CameraService(int(getattr(settings, "camera_index", 0)))
        self._engine, self._box = engine, secretbox
        self._lock = threading.Lock()
        self._tickets: dict[str, Ticket] = {}
        self._enroll: Optional[dict] = None
        self._enroll_cancel = threading.Event()

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self.usb.poll_once()
        self.usb.start()

    def stop(self) -> None:
        self.usb.stop()
        for t in list(self._tickets.values()):
            t.cancel.set()
        self._enroll_cancel.set()
        self.camera.close()

    # ------------------------------------------------------------------ lazy heavy parts
    def _model_dir(self) -> str:
        return getattr(self.s, "face_model_dir", None) or os.path.join("data", "models")

    def _get_engine(self):
        if self._engine is None:
            self._engine = facemod.FaceEngine(self._model_dir())
        return self._engine

    def _secretbox(self) -> crypto.SecretBox:
        if self._box is None:
            self._box = crypto.SecretBox(getattr(self.s, "mfa_secret_path", None) or os.path.join("data", "mfa_secret.key"))
        return self._box

    def models_ready(self) -> bool:
        return self._engine is not None or facemod.models_available(self._model_dir())

    # ------------------------------------------------------------------ config
    def get_config(self) -> dict:
        cfg = dict(CONFIG_DEFAULTS)
        for r in self.db.query("SELECT key, value FROM mfa_config"):
            if r["key"] in cfg:
                try:
                    cfg[r["key"]] = json.loads(r["value"])
                except ValueError:
                    pass
        return cfg

    def update_config(self, changes: dict, actor: dict) -> dict:
        self._require_admin(actor)
        clean: dict[str, Any] = {}
        allowed_factors = {"usb", "pin", "fingerprint", "face"}
        for k, v in changes.items():
            if k not in CONFIG_DEFAULTS:
                raise MfaError(f"unknown setting '{k}'")
            if k == "required_factors":
                if not isinstance(v, (list, tuple)):
                    raise MfaError("required_factors must be a list of authentication methods")
                factors = list(dict.fromkeys(str(x).strip().lower() for x in v))
                if set(factors) - allowed_factors:
                    raise MfaError("unsupported authentication method in policy")
                if "usb" not in factors:
                    raise MfaError("USB remains mandatory in this NetSentinel release")
                if len(factors) < 2:
                    raise MfaError("select USB and at least one additional authentication factor")
                clean[k] = factors
            elif isinstance(CONFIG_DEFAULTS[k], bool):
                if not isinstance(v, bool):
                    raise MfaError(f"{k} must be true or false")
                clean[k] = v
            elif k in CONFIG_RANGES:
                try:
                    v = type(CONFIG_DEFAULTS[k])(v)
                except (TypeError, ValueError):
                    raise MfaError(f"invalid value for {k}")
                lo, hi = CONFIG_RANGES[k]
                if not lo <= v <= hi:
                    raise MfaError(f"{k} must be between {lo} and {hi}")
                clean[k] = v
            else:
                clean[k] = v
        prospective = self.get_config()
        prospective.update(clean)
        if prospective.get("enabled"):
            missing = self._readiness_gaps(actor["username"], prospective.get("required_factors", []))
            if missing:
                raise MfaError("cannot enable this authentication policy yet: " + "; ".join(missing))
        now = utcnow_iso()
        with self.db.connect() as c:
            for k, v in clean.items():
                c.execute("INSERT INTO mfa_config (key,value,updated_at) VALUES (?,?,?) "
                          "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                          (k, json.dumps(v), now))
        self.db.audit(actor["username"], "mfa.config_changed", None, clean)
        self._log("config", "info", "config changed", actor["username"], details=clean)
        return self.get_config()

    def _readiness_gaps(self, username: str, factors: Optional[list[str]] = None) -> list[str]:
        factors = factors if factors is not None else self.get_config().get("required_factors", [])
        st = self.user_status(username)
        gaps = []
        if "usb" in factors and st["usb_active"] < 1:
            gaps.append("register at least one USB key")
        if "face" in factors and not st["face_enrolled"]:
            gaps.append("enrol a face")
        if "fingerprint" in factors and not st["fingerprint_bound"]:
            gaps.append("bind this account to an enrolled Windows Hello fingerprint")
        if st["recovery_codes_left"] < 1:
            gaps.append("generate at least one recovery code")
        return gaps

    def user_status(self, username: str) -> dict:
        q = self.db.query
        return {
            "username": username,
            "usb_active": q("SELECT COUNT(*) n FROM usb_devices WHERE username=? AND status='active'", (username,))[0]["n"],
            "usb_total": q("SELECT COUNT(*) n FROM usb_devices WHERE username=?", (username,))[0]["n"],
            "face_enrolled": bool(q("SELECT 1 FROM face_enrollments WHERE username=? AND status='active'", (username,))),
            "fingerprint_bound": bool(q("SELECT 1 FROM fingerprint_bindings WHERE username=?", (username,))),
            "recovery_codes_left": q("SELECT COUNT(*) n FROM recovery_codes WHERE username=? AND used_at IS NULL",
                                     (username,))[0]["n"],
        }

    def requires_mfa(self, username: str) -> bool:
        # Preserve per-account enrollment semantics while preventing enrolled accounts from
        # silently falling back to password-only authentication.
        if not self.get_config()["enabled"]:
            return False
        st = self.user_status(username)
        return bool(st["usb_total"] or st["face_enrolled"] or st["fingerprint_bound"])

    def fingerprint_status(self, username: str) -> dict:
        rows = self.db.query("SELECT windows_sid, bound_at FROM fingerprint_bindings WHERE username=?", (username,))
        probe = fingerprint.status()
        return {**probe, "bound": bool(rows), "bound_at": rows[0]["bound_at"] if rows else None}

    def bind_fingerprint(self, actor: dict) -> dict:
        self._require_admin(actor)
        try:
            sid = fingerprint.identify_current_user(timeout=45)
        except fingerprint.FingerprintError as ex:
            self._log("fingerprint", "failure", "binding_failed", actor["username"], details={"error": str(ex)[:180]})
            raise MfaError(str(ex))
        now = utcnow_iso()
        with self.db.connect() as c:
            existing = c.execute("SELECT username FROM fingerprint_bindings WHERE windows_sid=? AND username<>?",
                                 (sid, actor["username"])).fetchone()
            if existing:
                raise MfaError("this Windows account is already bound to another NetSentinel user")
            c.execute("INSERT INTO fingerprint_bindings (username,windows_sid,bound_at,bound_by) VALUES (?,?,?,?) "
                      "ON CONFLICT(username) DO UPDATE SET windows_sid=excluded.windows_sid,bound_at=excluded.bound_at,bound_by=excluded.bound_by",
                      (actor["username"], sid, now, actor["username"]))
        self.db.audit(actor["username"], "mfa.fingerprint_bound")
        self._log("fingerprint", "success", "fingerprint_bound", actor["username"])
        return self.fingerprint_status(actor["username"])

    # ------------------------------------------------------------------ audit + rate limiting
    def _log(self, stage: str, result: str, reason: Optional[str] = None, username: Optional[str] = None,
             device_id: Optional[str] = None, client: Optional[str] = None, details: Optional[dict] = None) -> None:
        self.db.execute("INSERT INTO auth_attempts (attempt_id,timestamp,username,device_id,client,stage,result,reason,details) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (new_id("ATT"), utcnow_iso(), username, device_id, client, stage, result, reason,
                         json.dumps(details) if details else None))
        if result in ("failure", "cancelled") or (stage == "session" and result == "success"):
            self.db.audit(username or "(unknown)", f"auth.mfa_{stage}_{result}", reason,
                          {"device": device_id, "client": client})

    def _locked_for(self, client: str, username: Optional[str] = None, device_id: Optional[str] = None) -> int:
        """Seconds left on a lockout (0 = free). Counts failed steps in a sliding window by client/user/device."""
        cfg = self.get_config()
        rows = self.db.query(
            "SELECT timestamp FROM auth_attempts WHERE result='failure' AND stage IN ('usb','face','liveness','recovery') "
            "AND timestamp>=? AND (client=? OR (? IS NOT NULL AND username=?) OR (? IS NOT NULL AND device_id=?)) "
            "ORDER BY timestamp DESC LIMIT ?",
            (_iso_ago(cfg["lockout_seconds"]), client, username, username, device_id, device_id, cfg["max_failures"]))
        if len(rows) < cfg["max_failures"]:
            return 0
        oldest = datetime.fromisoformat(rows[-1]["timestamp"])
        left = (oldest + timedelta(seconds=cfg["lockout_seconds"]) - datetime.now(timezone.utc)).total_seconds()
        return max(0, int(left) + 1)

    @staticmethod
    def _require_admin(actor: dict) -> None:
        if not actor or actor.get("role") != "admin":
            raise MfaError("administrator role required")

    # ------------------------------------------------------------------ USB: listing + registration + revocation
    def _device_row(self, device_id: str) -> Optional[dict]:
        r = self.db.query("SELECT * FROM usb_devices WHERE device_id=?", (device_id,))
        return r[0] if r else None

    @staticmethod
    def _public_device(r: dict) -> dict:
        return {k: r[k] for k in ("device_id", "username", "name", "label", "volume_serial", "status", "created_at",
                                  "created_by", "last_used_at", "revoked_at")} | {"fingerprint": r["fingerprint"][:16]}

    def list_devices(self, username: Optional[str] = None) -> list[dict]:
        rows = self.db.query("SELECT * FROM usb_devices WHERE (? IS NULL OR username=?) ORDER BY created_at DESC",
                             (username, username))
        return [self._public_device(r) for r in rows]

    def classify_drive(self, d: usbmod.Drive) -> dict:
        """What is this connected stick to NetSentinel? registered | revoked | unregistered | no_key."""
        info = {**d.public(), "status": "no_key", "device_id": None, "device_name": None}
        for kf in usbmod.find_keyfiles(d):
            row = self._device_row(kf["doc"]["device_id"])
            if row is None or row["public_key"] != kf["doc"]["public_key"]:
                info["status"] = "unregistered"
            elif row["status"] == "revoked":
                info.update(status="revoked", device_id=row["device_id"], device_name=row["name"])
            else:
                info.update(status="registered", device_id=row["device_id"], device_name=row["name"])
                break
        return info

    def drives(self) -> list[dict]:
        return [self.classify_drive(d) for d in self.usb.snapshot()]

    def register_usb(self, actor: dict, drive_path: str, name: str, pin: str) -> dict:
        self._require_admin(actor)
        if not NAME_RE.fullmatch(name or ""):
            raise MfaError("device name must be 1-64 characters (letters, digits, spaces, . , ' ( ) -)")
        problem = crypto.pin_problem(pin)
        if problem:
            raise MfaError(problem)
        drive = self.usb.get(drive_path)
        if drive is None:
            raise MfaError("no removable USB drive found at that location - insert the drive and refresh")
        for kf in usbmod.find_keyfiles(drive):
            row = self._device_row(kf["doc"]["device_id"])
            if row and row["status"] == "active":
                raise MfaError(f"this drive already holds the active key '{row['name']}'; revoke it first to re-register")
        device_id = crypto.new_device_id()
        doc, pub = crypto.create_keyfile(device_id, pin, self._secretbox())
        try:
            path = usbmod.write_keyfile(drive, doc)
        except usbmod.UsbError as ex:
            self._log("usb", "failure", "registration_unsupported_device", actor["username"], None, None, {"error": str(ex)})
            raise MfaError(str(ex))
        try:
            # self-test BEFORE committing: read the file back, unlock it and do a real challenge-response
            back = usbmod.read_keyfile(path)
            priv = crypto.unlock_keyfile(back, pin)
            msg = crypto.challenge_message("registration-test", device_id, secrets.token_bytes(32))
            if not crypto.verify(doc["public_key"], msg, crypto.sign(priv, msg)):
                raise MfaError("registration self-test failed")
            del priv
            with self.db.connect() as c:                         # one transaction
                c.execute("INSERT INTO usb_devices (device_id,username,name,public_key,fingerprint,volume_serial,label,"
                          "status,created_at,created_by) VALUES (?,?,?,?,?,?,?,'active',?,?)",
                          (device_id, actor["username"], name.strip(), doc["public_key"], doc["fingerprint"],
                           drive.volume_serial, drive.label, utcnow_iso(), actor["username"]))
        except Exception as ex:
            usbmod.remove_own_keyfile(path, drive)               # roll back the one file we created
            self._log("usb", "failure", "registration_failed", actor["username"], device_id, None, {"error": type(ex).__name__})
            raise MfaError(str(ex)) if isinstance(ex, MfaError) else MfaError(f"registration failed: {type(ex).__name__}")
        self.db.audit(actor["username"], "mfa.usb_registered", device_id, {"name": name, "drive": drive.path})
        self._log("usb", "success", "registered", actor["username"], device_id)
        return self._public_device(self._device_row(device_id))

    def revoke_device(self, actor: dict, device_id: str, reason: str = "") -> dict:
        self._require_admin(actor)
        row = self._device_row(device_id)
        if not row:
            raise MfaError("unknown device")
        if row["status"] == "revoked":
            raise MfaError("device is already revoked")
        now = utcnow_iso()
        with self.db.connect() as c:
            c.execute("UPDATE usb_devices SET status='revoked', revoked_at=? WHERE device_id=? AND status='active'", (now, device_id))
            c.execute("INSERT INTO usb_revocations (revocation_id,device_id,revoked_at,revoked_by,reason) VALUES (?,?,?,?,?)",
                      (new_id("REV"), device_id, now, actor["username"], (reason or "")[:200]))
        self.db.audit(actor["username"], "mfa.usb_revoked", device_id, {"reason": reason[:200]})
        self._log("usb", "info", "revoked", actor["username"], device_id)
        for t in list(self._tickets.values()):
            if t.device["device_id"] == device_id and t.state not in TERMINAL:
                self._fail(t, "revoked_usb", "usb")
        return self._public_device(self._device_row(device_id))

    # ------------------------------------------------------------------ login state machine
    def _on_usb_change(self, inserted: list, removed: list) -> None:
        for d in removed:
            for t in list(self._tickets.values()):
                if t.state not in TERMINAL and t.drive.path == d.path:
                    t.cancel.set()
                    t.state, t.reason, t.prompt = "cancelled", "usb_removed", "USB removed - sign-in cancelled"
                    self._log("usb", "cancelled", "usb_removed_during_auth", t.device["username"], t.device["device_id"], t.client)
                    self.camera.close(f"login:{t.id}")

    def _ticket(self, ticket_id: str) -> Ticket:
        t = self._tickets.get(ticket_id)
        if not t:
            raise MfaError("unknown or expired sign-in attempt")
        if t.state not in TERMINAL and time.time() > t.expires:
            self._fail(t, "expired", "session")
        return t

    def _fail(self, t: Ticket, reason: str, stage: str, details: Optional[dict] = None) -> None:
        if t.state in TERMINAL:
            return
        t.cancel.set()
        t.state, t.reason = "failed", reason
        t.prompt = "Access denied: " + reason.replace("_", " ")
        self._log(stage, "failure", reason, t.device["username"], t.device["device_id"], t.client, details)
        self.camera.close(f"login:{t.id}")

    def begin_login(self, drive_path: str, client: str = "local") -> dict:
        cfg = self.get_config()
        if not cfg["enabled"]:
            raise MfaError("multi-factor login is not enabled by an administrator")
        factors = tuple(cfg.get("required_factors", ["usb", "pin", "face"]))
        if "usb" not in factors or len(factors) < 2:
            raise MfaError("configured authentication policy is invalid; contact an administrator")
        wait = self._locked_for(client)
        if wait:
            self._log("usb", "failure", "rate_limited", None, None, client)
            raise MfaError(f"too many failed attempts - try again in {wait} s or use recovery login")
        drive = self.usb.get(drive_path)
        if drive is None:
            raise MfaError("USB drive is not connected")
        keyfiles = usbmod.find_keyfiles(drive)
        device, revoked = None, None
        for kf in keyfiles:
            row = self._device_row(kf["doc"]["device_id"])
            if row is None or row["public_key"] != kf["doc"]["public_key"]:
                continue
            if row["status"] == "revoked":
                revoked = revoked or row
                continue
            device = row
            break
        if device is None and revoked is not None:
            self._log("usb", "failure", "revoked_usb", revoked["username"], revoked["device_id"], client)
            raise MfaError("this USB key has been revoked")
        if device is None:
            self._log("usb", "failure", "unregistered_usb" if keyfiles else "no_key_on_usb", None, None, client,
                      {"drive": drive.label})
            raise MfaError("this USB drive is not registered with NetSentinel")
        missing = self._readiness_gaps(device["username"], list(factors))
        if missing:
            raise MfaError("account is not ready for the administrator's login policy: " + "; ".join(missing))
        for old in list(self._tickets.values()):
            if old.state not in TERMINAL:
                old.cancel.set()
                old.state, old.reason = "cancelled", "superseded"
                self.camera.close(f"login:{old.id}")
        now = time.time()
        pin_required = "pin" in factors
        t = Ticket(secrets.token_urlsafe(24), client, drive, device, secrets.token_bytes(32),
                   now, now + cfg["ticket_ttl"],
                   state="usb_pin" if pin_required else "usb_verifying",
                   prompt="Enter the PIN for this USB key" if pin_required else "Verifying USB security key",
                   required_factors=factors, face_threshold=float(cfg["face_threshold"]),
                   liveness_required=bool(cfg["liveness_required"]))
        with self._lock:
            self._tickets = {k: v for k, v in self._tickets.items() if now - v.created < 3600}
            self._tickets[t.id] = t
        self._log("usb", "info", "usb_detected", device["username"], device["device_id"], client)
        if not pin_required:
            self._verify_usb_key(t, None)
        return self.login_state(t.id)

    def verify_usb(self, ticket_id: str, pin: str) -> dict:
        t = self._ticket(ticket_id)
        if t.state != "usb_pin" or "pin" not in t.required_factors:
            raise MfaError(f"sign-in is not waiting for a PIN (state: {t.state})")
        self._verify_usb_key(t, pin)
        return self.login_state(t.id)

    def _verify_usb_key(self, t: Ticket, pin: Optional[str]) -> None:
        wait = self._locked_for(t.client, t.device["username"], t.device["device_id"])
        if wait:
            self._fail(t, "rate_limited", "usb")
            raise MfaError(f"too many failed attempts - try again in {wait} s")
        if not self.usb.is_present(t.drive):
            self._on_usb_change([], [t.drive])
            raise MfaError("USB removed - sign-in cancelled")
        row = self._device_row(t.device["device_id"])
        if row is None or row["status"] != "active":
            self._fail(t, "revoked_usb", "usb")
            raise MfaError("this USB key has been revoked")
        t.state = "usb_verifying"
        try:
            if t.drive.volume_serial != row["volume_serial"]:
                self._fail(t, "usb_serial_mismatch", "usb")
                raise MfaError("this key file is not on the USB drive it was registered to")
            doc = None
            for kf in usbmod.find_keyfiles(t.drive):
                if kf["doc"]["device_id"] == row["device_id"]:
                    doc = kf["doc"]
            if doc is None or doc["public_key"] != row["public_key"]:
                self._fail(t, "key_file_missing_or_changed", "usb")
                raise MfaError("key file missing or changed on the USB drive")
            if pin is None:
                try:
                    priv = crypto.unlock_keyfile_server(doc, self._secretbox())
                except crypto.KeyFileError as ex:
                    self._fail(t, "usb_server_unlock_failed", "usb")
                    raise MfaError(str(ex))
            else:
                try:
                    priv = crypto.unlock_keyfile(doc, pin)
                except crypto.BadPin:
                    t.pin_tries += 1
                    self._log("usb", "failure", "bad_pin", row["username"], row["device_id"], t.client)
                    if t.pin_tries >= 3:
                        self._fail(t, "too_many_wrong_pins", "usb")
                        raise MfaError("wrong PIN - sign-in attempt ended")
                    t.state = "usb_pin"
                    raise MfaError(f"wrong PIN ({3 - t.pin_tries} tries left)")
            msg = crypto.challenge_message(t.id, row["device_id"], t.challenge)
            ok = crypto.verify(row["public_key"], msg, crypto.sign(priv, msg))
            del priv
            t.challenge = b""
            if not ok:
                self._fail(t, "challenge_failed", "usb")
                raise MfaError("USB challenge-response failed")
        except MfaError:
            raise
        except Exception as ex:
            self._fail(t, "usb_error", "usb", {"error": type(ex).__name__})
            raise MfaError("could not read the USB key")
        self.db.execute("UPDATE usb_devices SET last_used_at=? WHERE device_id=?", (utcnow_iso(), row["device_id"]))
        self._log("usb", "success", "challenge_verified", row["username"], row["device_id"], t.client)
        self._continue_after_usb(t)

    def _continue_after_usb(self, t: Ticket) -> None:
        t.expires = time.time() + max(self.get_config()["face_timeout"], 45) + 60
        if "fingerprint" in t.required_factors:
            t.state, t.prompt = "fingerprint_scan", "Touch the Windows Hello fingerprint sensor"
            threading.Thread(target=self._fingerprint_worker, args=(t,), name="fingerprint-login", daemon=True).start()
        elif "face" in t.required_factors:
            self._start_face_worker(t)
        else:
            t.state, t.prompt = "success", "All required authentication factors verified"

    def _fingerprint_worker(self, t: Ticket) -> None:
        try:
            rows = self.db.query("SELECT windows_sid FROM fingerprint_bindings WHERE username=?", (t.device["username"],))
            if not rows:
                return self._fail(t, "fingerprint_not_bound", "fingerprint")
            if t.cancel.is_set() or t.state != "fingerprint_scan":
                return
            ok = fingerprint.verify_bound_user(rows[0]["windows_sid"], timeout=45)
            if t.cancel.is_set() or t.state != "fingerprint_scan":
                return
            if not ok:
                return self._fail(t, "fingerprint_mismatch", "fingerprint")
            self._log("fingerprint", "success", "fingerprint_verified", t.device["username"],
                      t.device["device_id"], t.client)
            if "face" in t.required_factors:
                self._start_face_worker(t)
            else:
                t.state, t.prompt = "success", "All required authentication factors verified"
        except fingerprint.FingerprintError as ex:
            self._fail(t, "fingerprint_failed", "fingerprint", {"error": str(ex)[:180]})
        except Exception as ex:
            log.exception("fingerprint verification failed")
            self._fail(t, "fingerprint_error", "fingerprint", {"error": type(ex).__name__})

    def _start_face_worker(self, t: Ticket) -> None:
        t.state, t.prompt = "face_scan", "USB verified - starting camera"
        threading.Thread(target=self._face_worker, args=(t,), name="face-login", daemon=True).start()

    def cancel_login(self, ticket_id: str) -> dict:
        t = self._ticket(ticket_id)
        if t.state not in TERMINAL:
            t.cancel.set()
            t.state, t.reason, t.prompt = "cancelled", "cancelled_by_user", "Sign-in cancelled"
            self._log("session", "cancelled", "cancelled_by_user", t.device["username"], t.device["device_id"], t.client)
            self.camera.close(f"login:{t.id}")
        return self.login_state(ticket_id)

    def claim(self, ticket_id: str, client: str = "local") -> dict:
        """Exchange a fully verified ticket for a normal NetSentinel session (once)."""
        t = self._ticket(ticket_id)
        if t.state != "success" or t.claimed or time.time() > t.expires:
            raise MfaError("sign-in is not complete or has expired")
        t.claimed = True
        res = self.auth.issue_session(t.device["username"], client, "+".join(t.required_factors))
        if not res.get("ok"):
            raise MfaError(res.get("error", "account unavailable"))
        self._log("session", "success", "+".join(t.required_factors), t.device["username"], t.device["device_id"], client)
        return res

    def login_state(self, ticket_id: str) -> dict:
        t = self._ticket(ticket_id)
        return {"ticket": t.id, "state": t.state, "prompt": t.prompt, "reason": t.reason,
                "device_name": t.device["name"], "username": t.device["username"], "drive": t.drive.label or t.drive.path,
                "required_factors": list(t.required_factors),
                "expires_in": max(0, int(t.expires - time.time())), "progress": dict(t.progress)}

    def login_frame(self, ticket_id: str) -> Optional[bytes]:
        self._ticket(ticket_id)
        return self.camera.latest_jpeg()

    def login_overview(self) -> dict:
        cfg = self.get_config()
        active = next((t for t in sorted(self._tickets.values(), key=lambda x: -x.created) if t.state not in TERMINAL), None)
        return {"enabled": cfg["enabled"], "required_factors": cfg.get("required_factors", []),
                "drives": self.drives() if cfg["enabled"] else [],
                "active_ticket": self.login_state(active.id) if active else None}

    # ------------------------------------------------------------------ face login worker
    def _load_templates(self, username: str) -> list[np.ndarray]:
        r = self.db.query("SELECT enrollment_id, template_blob FROM face_enrollments WHERE username=? AND status='active'", (username,))
        if not r:
            return []
        return facemod.unpack_templates(self._secretbox().open(bytes(r[0]["template_blob"]), r[0]["enrollment_id"].encode()))

    def _face_worker(self, t: Ticket) -> None:
        cfg, owner = self.get_config(), f"login:{t.id}"
        if "face" not in t.required_factors:
            return self._fail(t, "face_not_required", "face")
        thr, need_live = float(t.face_threshold), bool(t.liveness_required)
        try:
            engine = self._get_engine()
            templates = self._load_templates(t.device["username"])
            if not templates:
                return self._fail(t, "no_face_enrolled", "face")
            self.camera.open(owner)
        except FaceModelsMissing:
            return self._fail(t, "face_models_missing", "face")
        except CameraNotFound:
            return self._fail(t, "camera_unavailable", "face")
        except Exception as ex:
            log.exception("face login setup failed")
            return self._fail(t, "face_setup_error", "face", {"error": type(ex).__name__})
        direction = secrets.choice(["left", "right"])
        deadline = time.time() + cfg["face_timeout"]
        per_frame: list[dict] = []
        lms: list[np.ndarray] = []
        yaws: list[float] = []
        embedded = matched = good = 0
        challenge_ok = False
        t.state, t.prompt = "face_scan", "Look at the camera"
        try:
            while t.state == "face_scan" and not t.cancel.is_set():
                if time.time() > deadline:
                    return self._fail(t, "no_face_detected" if good == 0 else "timeout", "face")
                if not self.usb.is_present(t.drive):
                    return self._on_usb_change([], [t.drive])
                try:
                    frame = self.camera.read()
                except CameraDisconnected:
                    return self._fail(t, "camera_disconnected", "face")
                if frame is None:
                    continue
                faces = engine.detect(frame)
                if not faces:
                    t.prompt = "No face detected - look at the camera"
                    self.camera.publish(_annotate(frame, None, t.prompt, False))
                    continue
                f = faces[0]
                if len(faces) > 1 and faces[1].box[2] * faces[1].box[3] > 0.5 * f.box[2] * f.box[3]:
                    t.prompt = "Only one person should be in view"
                    self.camera.publish(_annotate(frame, f, t.prompt, False))
                    continue
                g = facemod.guidance(f, frame.shape)
                if g or f.score < 0.9:
                    t.prompt = g or "Hold still"
                    self.camera.publish(_annotate(frame, f, t.prompt, False))
                    continue
                x, y, w, h = f.box
                crop = frame[max(y, 0):y + h, max(x, 0):x + w]
                if crop.size == 0:
                    continue
                good += 1
                per_frame.append(liveness.frame_metrics(crop))
                lms.append(f.landmarks)
                yaw = liveness.yaw_ratio(f.landmarks)
                if abs(yaw) < 0.2:                                   # match only near-frontal frames
                    s = facemod.best_match(engine.embed(frame, f), templates)
                    embedded += 1
                    matched += 1 if s >= thr else 0
                    t.progress.update(frames=embedded, matched=matched)
                if need_live and embedded >= 4:
                    yaws.append(yaw)
                    t.prompt = f"Slowly turn your head to your {direction.upper()}"
                    challenge_ok = liveness.challenge_done(yaws, direction)
                else:
                    t.prompt = "Look straight at the camera"
                    challenge_ok = not need_live and embedded >= 4
                self.camera.publish(_annotate(frame, f, t.prompt, True))
                if embedded >= 8 and matched / embedded < 0.6:
                    return self._fail(t, "face_mismatch", "face", {"matched": matched, "frames": embedded})
                if challenge_ok and matched >= 3 and matched / embedded >= 0.6:
                    res = liveness.evaluate(per_frame, lms, challenge_ok, need_live) if need_live else \
                        liveness.LivenessResult(True)
                    if not res.passed:
                        return self._fail(t, "liveness_failed", "liveness", {"reasons": res.reasons, "metrics": res.metrics})
                    if t.cancel.is_set() or t.state != "face_scan" or not self.usb.is_present(t.drive):
                        return self._fail(t, "usb_removed", "usb")
                    t.state, t.prompt = "success", "Identity verified"
                    self._log("face", "success", "match", t.device["username"], t.device["device_id"], t.client,
                              {"matched": matched, "frames": embedded})
                    return
        except Exception as ex:
            log.exception("face login failed")
            self._fail(t, "face_error", "face", {"error": type(ex).__name__})
        finally:
            self.camera.close(owner)

    # ------------------------------------------------------------------ face enrollment
    def start_enrollment(self, actor: dict, consent: bool) -> dict:
        self._require_admin(actor)
        if not consent:
            raise MfaError("camera permission was not granted")
        if self._enroll and self._enroll["state"] == "running":
            raise MfaError("an enrollment is already running")
        try:
            engine = self._get_engine()
            self._secretbox()
            self.camera.open("enroll:" + actor["username"])
        except FaceModelsMissing as ex:
            raise MfaError(str(ex))
        except CameraNotFound as ex:
            raise MfaError(str(ex))
        except CameraError as ex:
            raise MfaError(str(ex))
        self._enroll_cancel.clear()
        self._enroll = {"state": "running", "prompt": "Look at the camera", "samples": 0, "needed": len(ENROLL_POSES),
                        "error": None, "username": actor["username"]}
        threading.Thread(target=self._enroll_worker, args=(actor, engine), name="face-enroll", daemon=True).start()
        self._log("enroll", "info", "face_enrollment_started", actor["username"])
        return self.enroll_state()

    def enroll_state(self) -> dict:
        return dict(self._enroll or {"state": "idle", "prompt": "", "samples": 0, "needed": len(ENROLL_POSES), "error": None})

    def cancel_enrollment(self) -> dict:
        self._enroll_cancel.set()
        return self.enroll_state()

    def enroll_frame(self) -> Optional[bytes]:
        return self.camera.latest_jpeg()

    def _enroll_worker(self, actor: dict, engine) -> None:
        owner, st = "enroll:" + actor["username"], self._enroll
        embs: list[np.ndarray] = []
        per_frame: list[dict] = []
        lms: list[np.ndarray] = []
        last, deadline = 0.0, time.time() + 90
        prompts = {"front": "Look straight at the camera", "left": "Turn your head slightly to your LEFT",
                   "right": "Turn your head slightly to your RIGHT"}
        try:
            while len(embs) < len(ENROLL_POSES):
                if self._enroll_cancel.is_set():
                    st.update(state="cancelled", prompt="Enrollment cancelled")
                    return
                if time.time() > deadline:
                    raise MfaError("timed out - no suitable face samples captured")
                pose = ENROLL_POSES[len(embs)]
                try:
                    frame = self.camera.read()
                except CameraDisconnected as ex:
                    raise MfaError(str(ex))
                if frame is None:
                    continue
                faces = engine.detect(frame)
                if not faces:
                    st["prompt"] = "No face detected - look at the camera"
                    self.camera.publish(_annotate(frame, None, st["prompt"], False))
                    continue
                f = faces[0]
                if len(faces) > 1 and faces[1].box[2] * faces[1].box[3] > 0.5 * f.box[2] * f.box[3]:
                    st["prompt"] = "Only one person should be in view"
                    self.camera.publish(_annotate(frame, f, st["prompt"], False))
                    continue
                g = facemod.guidance(f, frame.shape)
                yaw = liveness.yaw_ratio(f.landmarks)
                pose_ok = abs(yaw) < 0.12 if pose == "front" else (yaw > 0.12 if pose == "left" else yaw < -0.12)
                x, y, w, h = f.box
                crop = frame[max(y, 0):y + h, max(x, 0):x + w]
                if g or f.score < 0.9 or crop.size == 0 or not pose_ok:
                    st["prompt"] = g or prompts[pose]
                    self.camera.publish(_annotate(frame, f, st["prompt"], False))
                    continue
                m = liveness.frame_metrics(crop)
                if m["sharpness"] < liveness.SHARPNESS_MIN:
                    st["prompt"] = "Hold still - image is blurry"
                    continue
                if time.time() - last < 0.6:
                    continue
                last = time.time()
                embs.append(engine.embed(frame, f))
                per_frame.append(m)
                lms.append(f.landmarks)
                st.update(samples=len(embs), prompt=f"Captured {len(embs)}/{len(ENROLL_POSES)}")
                self.camera.publish(_annotate(frame, f, st["prompt"], True))
            res = liveness.evaluate(per_frame, lms, True, require_challenge=False)
            reasons = [r for r in res.reasons if r != "face is unnaturally rigid"]    # enrolment poses are deliberate
            if reasons:
                raise MfaError("enrollment rejected, capture does not look like a live face: " + ", ".join(reasons))
            self._save_face(actor["username"], embs, actor["username"], engine.model_name)
            st.update(state="done", prompt="Face enrolled")
        except MfaError as ex:
            st.update(state="failed", error=str(ex), prompt=str(ex))
            self._log("enroll", "failure", "face_enrollment_failed", actor["username"], details={"error": str(ex)})
        except Exception as ex:
            log.exception("enrollment failed")
            st.update(state="failed", error=f"{type(ex).__name__}", prompt="Enrollment failed")
            self._log("enroll", "failure", "face_enrollment_error", actor["username"], details={"error": type(ex).__name__})
        finally:
            self.camera.close(owner)

    def _save_face(self, username: str, embs: list[np.ndarray], actor: str, model_name: str) -> str:
        eid, now = new_id("FACE"), utcnow_iso()
        blob = self._secretbox().seal(facemod.pack_templates(embs), eid.encode())
        with self.db.connect() as c:                              # one transaction: replace old, insert new
            c.execute("UPDATE face_enrollments SET status='replaced', retired_at=? WHERE username=? AND status='active'",
                      (now, username))
            c.execute("INSERT INTO face_enrollments (enrollment_id,username,template_blob,sample_count,model_name,created_at,"
                      "created_by,status) VALUES (?,?,?,?,?,?,?,'active')", (eid, username, blob, len(embs), model_name, now, actor))
        self.db.audit(actor, "mfa.face_enrolled", eid, {"samples": len(embs), "model": model_name})
        self._log("enroll", "success", "face_enrolled", username)
        return eid

    def remove_face(self, actor: dict, username: str) -> None:
        self._require_admin(actor)
        with self.db.connect() as c:
            n = c.execute("UPDATE face_enrollments SET status='removed', retired_at=? WHERE username=? AND status='active'",
                          (utcnow_iso(), username)).rowcount
        if not n:
            raise MfaError("no active face enrollment")
        self.db.audit(actor["username"], "mfa.face_removed", username)

    def face_status(self, username: str) -> dict:
        r = self.db.query("SELECT enrollment_id, created_at, sample_count, model_name FROM face_enrollments "
                          "WHERE username=? AND status='active'", (username,))
        return {"enrolled": bool(r), **({k: r[0][k] for k in ("created_at", "sample_count", "model_name")} if r else {}),
                "models_ready": self.models_ready()}

    # ------------------------------------------------------------------ recovery
    def generate_recovery_codes(self, actor: dict, count: int = 8) -> list[str]:
        self._require_admin(actor)
        codes = ["-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(3)) for _ in range(count)]
        hashed = [(new_id("RC"), actor["username"], self.auth_hash(c), utcnow_iso()) for c in codes]
        with self.db.connect() as c:                              # old unused codes die with the new set
            c.execute("DELETE FROM recovery_codes WHERE username=? AND used_at IS NULL", (actor["username"],))
            c.executemany("INSERT INTO recovery_codes (code_id,username,code_hash,created_at) VALUES (?,?,?,?)", hashed)
        self.db.audit(actor["username"], "mfa.recovery_codes_generated", None, {"count": count})
        return codes

    @staticmethod
    def _norm_code(code: str) -> str:
        return re.sub(r"[^A-Z0-9]", "", (code or "").upper())

    def auth_hash(self, code: str) -> str:
        from netsentinel.auth import hash_password
        return hash_password(self._norm_code(code))

    def recovery_login(self, username: str, password: str, code: str, client: str = "local") -> dict:
        from netsentinel.auth import verify_password
        wait = self._locked_for(client, username)
        if wait:
            self._log("recovery", "failure", "rate_limited", username, None, client)
            raise MfaError(f"too many failed attempts - try again in {wait} s")
        generic = MfaError("invalid username, password or recovery code")
        if not self.auth.verify_current(username or "", password or ""):
            self._log("recovery", "failure", "bad_password", username, None, client)
            raise generic
        user = self.auth.get_user(username)
        norm = self._norm_code(code)
        rows = self.db.query("SELECT code_id, code_hash FROM recovery_codes WHERE username=? AND used_at IS NULL", (user["username"],))
        hit = None
        for r in rows:                                            # check all: timing does not reveal which code matched
            if verify_password(norm, r["code_hash"]) and hit is None:
                hit = r["code_id"]
        if hit is None:
            self._log("recovery", "failure", "bad_code", user["username"], None, client)
            raise generic
        with self.db.connect() as c:
            n = c.execute("UPDATE recovery_codes SET used_at=? WHERE code_id=? AND used_at IS NULL", (utcnow_iso(), hit)).rowcount
        if n != 1:
            raise generic
        res = self.auth.issue_session(user["username"], client, "recovery_code")
        self._log("recovery", "success", "recovery_code_used", user["username"], None, client)
        self.db.audit(user["username"], "auth.mfa_recovery_used", client)
        if self.on_recovery_used:
            try:
                self.on_recovery_used(user["username"], client)
            except Exception:
                log.exception("recovery notification failed")
        return res

    # ------------------------------------------------------------------ misc
    def recent_attempts(self, limit: int = 200) -> list[dict]:
        rows = self.db.query("SELECT * FROM auth_attempts ORDER BY timestamp DESC LIMIT ?", (limit,))
        for r in rows:
            r["details"] = json.loads(r["details"]) if r["details"] else {}
        return rows

    def system_info(self) -> dict:
        return {"usb_monitor_running": self.usb.is_running(), "usb_monitor_error": self.usb.last_error,
                "platform": "windows" if os.name == "nt" else "other", "face_models_ready": self.models_ready(),
                "fingerprint": fingerprint.status(),
                "model_dir": self._model_dir(), "camera_in_use": self.camera.is_open()}

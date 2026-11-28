"""USB + face authentication tests. Hardware (USB, webcam) is replaced by fakes; the cryptography, SQLite, state
machine, rate limiting and recovery logic are real. They do NOT prove behaviour on real Windows USB/webcam hardware."""
import json
import os
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

from netsentinel.auth import AuthService
from netsentinel.db.database import Database
from netsentinel.mfa import crypto, liveness, usb as usbmod
from netsentinel.mfa.face import Face, best_match, pack_templates, unpack_templates
from netsentinel.mfa.service import MfaError, MfaService

PIN = "482915"
ADMIN = {"username": "alice", "role": "admin"}


# ------------------------------------------------------------------ fakes
class FakeEngine:
    """Identity and yaw are smuggled in two pixels of the frame, so the real service logic can be driven."""
    model_name = "fake-engine"

    def detect(self, frame):
        if frame[0, 0, 2] == 0:
            return []
        yaw = (int(frame[0, 1, 0]) - 128) / 100.0
        lm = np.array([[260, 200], [380, 200], [320 + yaw * 120, 240], [280, 300], [360, 300]], dtype=np.float32)
        return [Face((200, 120, 240, 240), 0.99, lm, np.zeros(15, np.float32))]

    def embed(self, frame, face):
        return np.eye(128, dtype=np.float32)[int(frame[0, 0, 0])]


def make_frame(identity=1, yaw=0.0, present=True, kind="real", seed=0):
    rng = np.random.default_rng(seed)
    f = np.clip(rng.normal(120, 35, (480, 640, 3)), 20, 230).astype(np.uint8)
    if kind == "screen":                               # fine pixel-grid pattern, like a phone/monitor replay
        xx = np.arange(640)[None, :, None]
        f = np.clip(f * 0.4 + 90 + 70 * np.sin(xx * 2 * np.pi / 3.1), 0, 255).astype(np.uint8) * np.ones((480, 1, 3), np.uint8)
    if kind == "flat":
        f = np.full((480, 640, 3), 128, np.uint8)
    f[0, 0, 0], f[0, 0, 2], f[0, 1, 0] = identity, 255 if present else 0, int(round(128 + yaw * 100))
    return f


def sweep(identity=1, kind="real", turn=True, frontal=12):
    """Frontal frames, then the head turns both ways (satisfies either random challenge direction)."""
    yaws = [0.0] * frontal
    if turn:
        yaws += [0.1, 0.2, 0.35, 0.5, 0.35, 0.1, 0.0, -0.1, -0.2, -0.35, -0.5, -0.35, -0.1, 0.0]
    yaws += [0.0] * 20
    return [make_frame(identity, y + (0.004 if i % 2 else 0), True, kind, seed=i) for i, y in enumerate(yaws)]


class FakeCap:
    def __init__(self, frames, loop=False):
        self.frames, self.i, self.loop, self.released, self.t0 = frames, 0, loop, False, time.time()

    def isOpened(self):
        return True

    def read(self):
        time.sleep(0.001)
        if callable(self.frames):                       # time-driven scene: frames(index, seconds since start)
            self.i += 1
            return True, self.frames(self.i, time.time() - self.t0)
        if self.i >= len(self.frames):
            if not self.loop:
                return False, None
            self.i = 0
        f = self.frames[self.i]
        self.i += 1
        return True, f

    def release(self):
        self.released = True


class FakeCameraFactory:
    def __init__(self, frames=None, available=True, loop=False):
        self.frames, self.available, self.loop, self.opened = frames or [], available, loop, 0

    def __call__(self, index):
        self.opened += 1
        if not self.available:
            return SimpleNamespace(isOpened=lambda: False, release=lambda: None)
        return FakeCap(self.frames if callable(self.frames) else list(self.frames), self.loop)


class Env:
    def __init__(self, tmp_path, frames=None, cam_available=True):
        from netsentinel.mfa.camera import CameraService
        self.tmp = Path(tmp_path)
        self.db = Database(str(self.tmp / "t.db"))
        self.auth = AuthService(self.db, max_failures=5, lockout_seconds=60, session_seconds=60)
        self.auth.create_user("alice", "Passw0rd-ok", "admin")
        self.auth.create_user("bob", "Passw0rd-ok", "analyst")
        self.stick = self.tmp / "stickA"; self.stick.mkdir()
        self.stick2 = self.tmp / "stickB"; self.stick2.mkdir()
        self.present = {"A": True, "B": False}
        self.factory = FakeCameraFactory(frames if frames is not None else sweep(), cam_available)
        self.sent = []
        s = SimpleNamespace(face_model_dir=str(self.tmp / "models"), mfa_secret_path=str(self.tmp / "secret.key"),
                            camera_index=0, usb_poll_interval=0.05)
        self.mfa = MfaService(self.db, s, self.auth, usb_monitor=usbmod.UsbMonitor(provider=self._provider),
                              camera=CameraService(0, self.factory, stall_seconds=0.2), engine=FakeEngine(),
                              on_recovery_used=lambda u, c: self.sent.append((u, c)))
        self.mfa.usb.poll_once()

    def _provider(self):
        out = []
        for key, path, ser in (("A", self.stick, "AAAA1111"), ("B", self.stick2, "BBBB2222")):
            if self.present[key]:
                out.append(usbmod.Drive(str(path), key, ser, "FAT32", 8 << 30, 4 << 30))
        return out

    def plug(self, key, on=True):
        self.present[key] = on
        self.mfa.usb.poll_once()

    def path(self, key="A"):
        return str(self.stick if key == "A" else self.stick2)

    def register(self, key="A", name="Office key", pin=PIN):
        return self.mfa.register_usb(ADMIN, self.path(key), name, pin)

    def enroll_face_directly(self, identity=1):
        embs = [np.eye(128, dtype=np.float32)[identity] for _ in range(5)]
        self.mfa._save_face("alice", embs, "alice", "fake-engine")

    def set_cfg(self, **kw):
        now = "2026-01-01T00:00:00+00:00"
        for k, v in kw.items():
            self.db.execute("INSERT INTO mfa_config VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (k, json.dumps(v), now))

    def ready(self, enabled=True, **cfg):
        self.register()
        self.enroll_face_directly()
        self.mfa.generate_recovery_codes(ADMIN)
        self.set_cfg(**{"enabled": enabled, "face_timeout": 3, **cfg})

    def full_login(self, pin=PIN):
        st = self.mfa.begin_login(self.path("A"))
        self.mfa.verify_usb(st["ticket"], pin)
        return st["ticket"], self.wait(st["ticket"])

    def wait(self, ticket, secs=8):
        end = time.time() + secs
        while time.time() < end:
            st = self.mfa.login_state(ticket)
            if st["state"] in ("success", "failed", "cancelled"):
                return st
            time.sleep(0.02)
        return self.mfa.login_state(ticket)

    def attempts(self, **where):
        return [a for a in self.mfa.recent_attempts() if all(a.get(k) == v for k, v in where.items())]


# ------------------------------------------------------------------ 1-3: USB registration
def test_01_usb_registration_success_and_no_private_key_in_db(tmp_path):
    e = Env(tmp_path)
    dev = e.register()
    assert dev["status"] == "active" and dev["name"] == "Office key" and dev["username"] == "alice"
    kf = usbmod.find_keyfiles(e.mfa.usb.snapshot()[0])
    assert len(kf) == 1 and kf[0]["doc"]["device_id"] == dev["device_id"]
    dump = json.dumps(e.db.query("SELECT * FROM usb_devices"))
    raw = open(kf[0]["path"]).read()
    assert "BEGIN" not in raw and "ciphertext" in raw                  # private key only inside the encrypted blob
    priv = crypto.unlock_keyfile(kf[0]["doc"], PIN)
    private_b64 = crypto.b64e(priv.private_bytes_raw())
    assert private_b64 not in dump and private_b64 not in raw          # never plaintext, never in SQLite
    with pytest.raises(crypto.BadPin):
        crypto.unlock_keyfile(kf[0]["doc"], "000111")


def test_02_registration_with_no_device_connected(tmp_path):
    e = Env(tmp_path)
    e.plug("A", False)
    with pytest.raises(MfaError, match="no removable USB drive"):
        e.register()
    with pytest.raises(MfaError, match="no removable USB drive"):
        e.mfa.register_usb(ADMIN, "/does/not/exist", "x", PIN)             # arbitrary paths are never accepted
    assert e.db.query("SELECT COUNT(*) n FROM usb_devices")[0]["n"] == 0


def test_03_registration_on_unsupported_device_leaves_no_residue(tmp_path):
    e = Env(tmp_path)
    full = usbmod.Drive(e.path("A"), "FULL", "CCCC3333", "FAT32", 1 << 20, 100)       # no free space
    e.mfa.usb.provider = lambda: [full]
    e.mfa.usb.poll_once()
    with pytest.raises(MfaError, match="free space"):
        e.mfa.register_usb(ADMIN, e.path("A"), "x", PIN)
    gone = usbmod.Drive(str(e.tmp / "vanished"), "GONE", "DDDD4444", "FAT32", 8 << 30, 4 << 30)  # write error
    e.mfa.usb.provider = lambda: [gone]
    e.mfa.usb.poll_once()
    with pytest.raises(MfaError, match="cannot write"):
        e.mfa.register_usb(ADMIN, gone.path, "x", PIN)
    assert e.db.query("SELECT COUNT(*) n FROM usb_devices")[0]["n"] == 0


def test_registration_rules(tmp_path):
    e = Env(tmp_path)
    with pytest.raises(MfaError, match="administrator"):
        e.mfa.register_usb({"username": "bob", "role": "analyst"}, e.path(), "x", PIN)
    with pytest.raises(MfaError, match="at least"):
        e.register(pin="123")
    with pytest.raises(MfaError, match="device name"):
        e.register(name="<script>")
    (e.stick / "holiday.jpg").write_bytes(b"precious")
    e.register()
    assert (e.stick / "holiday.jpg").read_bytes() == b"precious"            # user files untouched
    with pytest.raises(MfaError, match="already holds"):
        e.register(name="again")


# ------------------------------------------------------------------ 4-7: USB authentication
def test_04_correct_usb_authenticates_and_starts_face_stage(tmp_path):
    e = Env(tmp_path)
    e.ready()
    st = e.mfa.begin_login(e.path())
    assert st["state"] == "usb_pin" and e.factory.opened == 0                # camera NOT started before USB verified
    st = e.mfa.verify_usb(st["ticket"], PIN)
    assert st["state"] == "face_scan"
    assert e.attempts(stage="usb", result="success")


def test_05_unregistered_usb_denied_and_logged(tmp_path):
    e = Env(tmp_path)
    e.ready()
    e.plug("B")
    with pytest.raises(MfaError, match="not registered"):
        e.mfa.begin_login(e.path("B"))                                        # blank stick
    other = Env(tmp_path / "other")                                           # key made by a DIFFERENT installation
    other.register()
    doc = usbmod.find_keyfiles(other.mfa.usb.snapshot()[0])[0]["doc"]
    usbmod.write_keyfile(e.mfa.usb.get(e.path("B")), doc)
    with pytest.raises(MfaError, match="not registered"):
        e.mfa.begin_login(e.path("B"))
    assert len(e.attempts(stage="usb", result="failure")) >= 2 and e.factory.opened == 0


def test_06_revoked_usb_denied_and_reregistration_works(tmp_path):
    e = Env(tmp_path)
    e.ready()
    dev = e.mfa.list_devices()[0]
    pending = e.mfa.begin_login(e.path())["ticket"]
    e.mfa.revoke_device(ADMIN, dev["device_id"], "lost")
    assert e.mfa.login_state(pending)["state"] == "failed"                    # in-flight login killed
    with pytest.raises(MfaError, match="revoked"):
        e.mfa.begin_login(e.path())
    assert e.db.query("SELECT COUNT(*) n FROM usb_revocations")[0]["n"] == 1
    assert e.mfa.drives()[0]["status"] == "revoked"
    new = e.register(name="Replacement")                                      # re-registration on the same stick
    assert new["device_id"] != dev["device_id"]
    assert e.mfa.begin_login(e.path())["state"] == "usb_pin"


def test_revoked_usb_blocks_login_and_recovery_falls_back(tmp_path):
    """Regression: revoked USB keys must never authenticate, so admin must fall back to recovery login."""
    e = Env(tmp_path)
    e.ready()
    dev = e.mfa.list_devices()[0]
    assert dev["status"] == "active"

    # Revoke every USB device for admin.
    for d in e.mfa.list_devices():
        e.mfa.revoke_device(ADMIN, d["device_id"], "stolen")

    # Revoked stick must NOT be able to begin a login.
    with pytest.raises(MfaError, match="revoked"):
        e.mfa.begin_login(e.path())
    assert e.mfa.login_overview()["drives"][0]["status"] == "revoked"

    # Recovery login with a valid code still works (no USB involved).
    codes = e.mfa.generate_recovery_codes(ADMIN)
    res = e.mfa.recovery_login("alice", "Passw0rd-ok", codes[0])
    assert res["ok"] and e.auth.session(res["token"])["username"] == "alice"

    # Same one-time code cannot be used again (consume once, no replay).
    with pytest.raises(MfaError):
        e.mfa.recovery_login("alice", "Passw0rd-ok", codes[0])

    # Rate limiting still applies to recovery attempts after repeated failures.
    for _ in range(5):
        with pytest.raises(MfaError):
            e.mfa.recovery_login("alice", "wrongpassword", "AAAA-BBBB-CCCC")
    wait = e.mfa._locked_for("local", "alice")
    assert wait > 0


def test_07_usb_removed_during_authentication(tmp_path):
    e = Env(tmp_path, frames=sweep(frontal=400), cam_available=True)
    e.ready(face_timeout=20)
    t = e.mfa.begin_login(e.path())["ticket"]
    e.plug("A", False)                                                        # pulled while waiting for the PIN
    assert e.mfa.login_state(t)["state"] == "cancelled" and e.mfa.login_state(t)["reason"] == "usb_removed"
    e.plug("A")
    t2 = e.mfa.begin_login(e.path())["ticket"]
    e.mfa.verify_usb(t2, PIN)
    time.sleep(0.05)
    e.plug("A", False)                                                        # pulled during the face scan
    st = e.wait(t2)
    assert st["state"] == "cancelled" and st["reason"] == "usb_removed"
    with pytest.raises(MfaError):
        e.mfa.claim(t2)


# ------------------------------------------------------------------ 8-14: face + combinations
def test_08_correct_face_and_usb_gives_a_working_session(tmp_path):
    e = Env(tmp_path)
    e.ready()
    t, st = e.full_login()
    assert st["state"] == "success", st
    res = e.mfa.claim(t)
    assert res["ok"] and e.auth.session(res["token"])["username"] == "alice"
    with pytest.raises(MfaError):
        e.mfa.claim(t)                                                        # a ticket is single-use
    assert e.attempts(stage="session", result="success")


def test_09_incorrect_face_denied(tmp_path):
    e = Env(tmp_path, frames=sweep(identity=7))
    e.ready()
    t, st = e.full_login()
    assert st["state"] == "failed" and st["reason"] == "face_mismatch"
    with pytest.raises(MfaError):
        e.mfa.claim(t)                                                        # 13: USB valid, face invalid -> no session


def test_10_no_face_detected(tmp_path):
    e = Env(tmp_path, frames=[make_frame(1, 0, present=False, seed=i) for i in range(50)], cam_available=True)
    e.factory.loop = True
    e.ready()
    t, st = e.full_login()
    assert st["state"] == "failed" and st["reason"] == "no_face_detected"


def test_11_webcam_unavailable_and_disconnect(tmp_path):
    e = Env(tmp_path, cam_available=False)
    e.ready()
    t, st = e.full_login()
    assert st["state"] == "failed" and st["reason"] == "camera_unavailable"
    e2 = Env(tmp_path / "e2", frames=sweep(frontal=3, turn=False)[:3])        # frames stop -> unplugged mid-scan
    e2.ready()
    t2, st2 = e2.full_login()
    assert st2["state"] == "failed" and st2["reason"] == "camera_disconnected"
    with pytest.raises(MfaError, match="no webcam"):
        Env(tmp_path / "e3", cam_available=False).mfa.start_enrollment(ADMIN, True)
    with pytest.raises(MfaError, match="permission"):
        e.mfa.start_enrollment(ADMIN, False)


def test_12_liveness_failures(tmp_path):
    # screen replay (pixel grid) that even performs the head turn
    e = Env(tmp_path, frames=sweep(kind="screen"))
    e.ready()
    _, st = e.full_login()
    assert st["state"] == "failed" and st["reason"] == "liveness_failed", st
    assert any("pixel pattern" in json.dumps(a["details"]) for a in e.attempts(stage="liveness"))
    # photo held still: correct face but never turns -> cannot complete the random challenge
    e2 = Env(tmp_path / "e2", frames=sweep(turn=False))
    e2.ready()
    e2.factory.loop = True
    _, st2 = e2.full_login()
    assert st2["state"] == "failed" and st2["reason"] == "timeout"


def test_14_face_valid_but_usb_invalid_never_opens_camera(tmp_path):
    e = Env(tmp_path)
    e.ready()
    t = e.mfa.begin_login(e.path())["ticket"]
    with pytest.raises(MfaError, match="wrong PIN"):
        e.mfa.verify_usb(t, "999999")
    assert e.factory.opened == 0
    shutil_target = e.stick2
    e.plug("B")
    for f in usbmod.find_keyfiles(e.mfa.usb.snapshot()[0]):                   # key copied to ANOTHER stick, right PIN
        usbmod.write_keyfile(e.mfa.usb.get(e.path("B")), f["doc"])
    e.plug("A", False)
    t2 = e.mfa.begin_login(e.path("B"))["ticket"]
    with pytest.raises(MfaError, match="registered to"):
        e.mfa.verify_usb(t2, PIN)
    assert e.factory.opened == 0


# ------------------------------------------------------------------ 15: recovery
def test_15_recovery_codes(tmp_path):
    e = Env(tmp_path)
    e.ready()
    assert e.mfa.requires_mfa("alice") and not e.mfa.requires_mfa("bob")
    codes = e.mfa.generate_recovery_codes(ADMIN)
    assert len(codes) == 8 and "".join(codes)[:4] not in json.dumps(e.db.query("SELECT code_hash FROM recovery_codes"))
    with pytest.raises(MfaError):
        e.mfa.recovery_login("alice", "wrong", codes[0])
    with pytest.raises(MfaError):
        e.mfa.recovery_login("alice", "Passw0rd-ok", "AAAA-BBBB-CCCC")
    res = e.mfa.recovery_login("alice", "Passw0rd-ok", codes[0].lower().replace("-", " "))
    assert res["ok"] and e.auth.session(res["token"]) and e.sent == [("alice", "local")]
    with pytest.raises(MfaError):
        e.mfa.recovery_login("alice", "Passw0rd-ok", codes[0])                # one-time
    assert e.mfa.recovery_login("alice", "Passw0rd-ok", codes[1])["ok"]
    e.mfa.generate_recovery_codes(ADMIN)                                      # regenerating voids the old set
    with pytest.raises(MfaError):
        e.mfa.recovery_login("alice", "Passw0rd-ok", codes[2])


# ------------------------------------------------------------------ security properties
def test_replay_and_copied_file_resistance(tmp_path):
    e = Env(tmp_path)
    e.ready()
    row = e.db.query("SELECT * FROM usb_devices")[0]
    doc = usbmod.find_keyfiles(e.mfa.usb.snapshot()[0])[0]["doc"]
    priv = crypto.unlock_keyfile(doc, PIN)
    c = os.urandom(32)
    sig = crypto.sign(priv, crypto.challenge_message("T1", row["device_id"], c))
    assert crypto.verify(row["public_key"], crypto.challenge_message("T1", row["device_id"], c), sig)
    assert not crypto.verify(row["public_key"], crypto.challenge_message("T2", row["device_id"], c), sig)       # other ticket
    assert not crypto.verify(row["public_key"], crypto.challenge_message("T1", row["device_id"], os.urandom(32)), sig)
    t1, t2 = e.mfa.begin_login(e.path())["ticket"], None
    c1 = e.mfa._tickets[t1].challenge
    t2 = e.mfa.begin_login(e.path())["ticket"]
    assert c1 != e.mfa._tickets[t2].challenge                                 # fresh random challenge every attempt
    forged = dict(doc, ciphertext=crypto.b64e(os.urandom(48)))                # tampered file
    with pytest.raises(crypto.BadPin):
        crypto.unlock_keyfile(forged, PIN)
    hostile = dict(doc, kdf=dict(doc["kdf"], n=2 ** 30))                      # memory-exhaustion attempt
    with pytest.raises(crypto.KeyFileError):
        crypto.parse_keyfile(json.dumps(hostile))
    with pytest.raises(crypto.KeyFileError):
        crypto.parse_keyfile("{not json")


def test_rate_limiting_locks_out_after_repeated_failures(tmp_path):
    e = Env(tmp_path)
    e.ready()
    e.set_cfg(max_failures=3, lockout_seconds=60)
    for _ in range(3):
        t = e.mfa.begin_login(e.path())["ticket"]
        with pytest.raises(MfaError):
            e.mfa.verify_usb(t, "000000")
    with pytest.raises(MfaError, match="too many failed attempts"):
        e.mfa.begin_login(e.path())
    with pytest.raises(MfaError, match="too many"):
        e.mfa.recovery_login("alice", "Passw0rd-ok", "AAAA-BBBB-CCCC")
    assert "000000" not in json.dumps(e.mfa.recent_attempts()) and "000000" not in json.dumps(e.db.recent_audit())


def test_enable_requires_all_factors_and_admin(tmp_path):
    e = Env(tmp_path)
    with pytest.raises(MfaError, match="register at least one USB"):
        e.mfa.update_config({"enabled": True}, ADMIN)
    with pytest.raises(MfaError, match="administrator"):
        e.mfa.update_config({"enabled": False}, {"username": "bob", "role": "analyst"})
    with pytest.raises(MfaError):
        e.mfa.update_config({"face_threshold": 5}, ADMIN)
    e.register(); e.enroll_face_directly(); e.mfa.generate_recovery_codes(ADMIN)
    assert e.mfa.update_config({"enabled": True}, ADMIN)["enabled"] is True
    dev = e.mfa.list_devices()[0]
    e.mfa.revoke_device(ADMIN, dev["device_id"], "lost")
    assert e.mfa.requires_mfa("alice")                                        # revoking all USBs must NOT fall back to password-only
    with pytest.raises(MfaError, match="administrator"):
        e.mfa.revoke_device({"username": "bob", "role": "analyst"}, dev["device_id"])


def test_face_templates_are_encrypted_and_no_images_stored(tmp_path):
    e = Env(tmp_path)
    emb = [np.random.default_rng(i).normal(size=128).astype(np.float32) for i in range(5)]
    e.mfa._save_face("alice", emb, "alice", "m")
    blob = bytes(e.db.query("SELECT template_blob FROM face_enrollments")[0]["template_blob"])
    assert blob.startswith(b"NS1") and emb[0].tobytes() not in blob
    eid = e.db.query("SELECT enrollment_id FROM face_enrollments")[0]["enrollment_id"]
    back = unpack_templates(e.mfa._secretbox().open(blob, eid.encode()))
    assert np.allclose(back[0], emb[0])
    with pytest.raises(Exception):
        e.mfa._secretbox().open(blob, b"other-enrollment")                    # bound to its own row
    e.mfa._save_face("alice", emb, "alice", "m")                              # re-enrolment replaces
    st = [r["status"] for r in e.db.query("SELECT status FROM face_enrollments ORDER BY created_at")]
    assert st == ["replaced", "active"]
    assert not [p for p in e.tmp.rglob("*") if p.suffix.lower() in (".jpg", ".jpeg", ".png", ".bmp")]


def test_face_enrollment_flow_end_to_end(tmp_path):
    def scene(i, t):                                   # 3 frontal samples, then turn left, then turn right
        yaw = 0.0 if t < 2.0 else (0.2 if t < 3.0 else -0.2)
        return make_frame(3, yaw + (0.004 if i % 2 else 0), True, "real", seed=i % 50)
    e = Env(tmp_path, frames=scene)
    e.mfa.start_enrollment(ADMIN, True)
    end = time.time() + 20
    while time.time() < end and e.mfa.enroll_state()["state"] == "running":
        time.sleep(0.05)
    assert e.mfa.enroll_state()["state"] == "done", e.mfa.enroll_state()
    assert e.mfa.face_status("alice")["enrolled"] and not e.mfa.camera.is_open()
    assert e.db.query("SELECT sample_count FROM face_enrollments")[0]["sample_count"] == 5


# ------------------------------------------------------------------ 16: migration without data loss
LEGACY_TABLES = "network_events users audit_log incidents system_settings fim_baseline"


def test_16_migration_preserves_existing_data_and_is_idempotent(tmp_path):
    schema = Path(__file__).parents[1] / "netsentinel" / "db" / "schema.sql"
    path = str(tmp_path / "legacy.db")
    c = sqlite3.connect(path)
    c.executescript(schema.read_text())                                       # a database as it was BEFORE this feature
    c.execute("INSERT INTO network_events (event_id,timestamp,src_ip,dst_ip,protocol,length) VALUES ('E1','2026-01-01','1.1.1.1','2.2.2.2','TCP',60)")
    c.execute("INSERT INTO users (username,password_hash,role,created_at) VALUES ('admin','h','admin','2026-01-01')")
    c.execute("INSERT INTO audit_log VALUES ('A1','2026-01-01','admin','x',NULL,NULL)")
    c.commit(); c.close()
    for _ in range(2):                                                        # twice: idempotent
        db = Database(path)
    assert db.query("SELECT event_id FROM network_events") == [{"event_id": "E1"}]
    assert db.query("SELECT username, password_hash FROM users") == [{"username": "admin", "password_hash": "h"}]
    assert db.query("SELECT COUNT(*) n FROM audit_log")[0]["n"] == 1
    names = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"usb_devices", "usb_revocations", "face_enrollments", "auth_attempts", "mfa_config", "recovery_codes"} <= names
    assert db.query("SELECT name FROM schema_migrations") == [{"name": "mfa_001_usb_face"}]
    with pytest.raises(sqlite3.IntegrityError):                               # constraints are enforced
        db.execute("INSERT INTO usb_devices (device_id,username,name,public_key,fingerprint,volume_serial,status,created_at,created_by) "
                   "VALUES ('d','admin','n','k','f','s','bogus','t','a')")


# ------------------------------------------------------------------ session + liveness unit tests
def test_session_absolute_expiry_and_issue_session(tmp_path):
    db = Database(str(tmp_path / "s.db"))
    a = AuthService(db, session_seconds=1000, absolute_session_seconds=1)
    a.create_user("alice", "Passw0rd-ok", "admin")
    res = a.issue_session("alice", "x", "usb+face")
    assert a.session(res["token"])
    time.sleep(1.1)
    assert a.session(res["token"]) is None                                    # absolute cap beats the sliding idle timer
    a.db.execute("UPDATE users SET disabled=1 WHERE username='alice'")
    assert not a.issue_session("alice")["ok"]


def test_liveness_metrics_separate_real_from_screen_and_flat():
    def m(kind):
        return liveness.frame_metrics(make_frame(kind=kind)[120:360, 200:440])
    real, screen, flat = m("real"), m("screen"), m("flat")
    assert screen["moire"] > liveness.MOIRE_PEAK_MAX > real["moire"]
    assert flat["sharpness"] < liveness.SHARPNESS_MIN < real["sharpness"]
    rigid = [np.array([[260, 200], [380, 200], [320, 240], [280, 300], [360, 300]], np.float32)] * 10
    assert liveness.nonrigid_score(rigid) < liveness.NONRIGID_MIN
    assert liveness.challenge_done([0, 0.1, 0.4], "left") and not liveness.challenge_done([0, 0.1, 0.4], "right")


def test_template_roundtrip_and_matching():
    t = [np.eye(128, dtype=np.float32)[i] for i in range(3)]
    assert best_match(np.eye(128, dtype=np.float32)[1], unpack_templates(pack_templates(t))) > 0.99
    assert best_match(np.eye(128, dtype=np.float32)[50], t) < 0.1



def test_admin_policy_usb_face_without_login_pin(tmp_path):
    e = Env(tmp_path)
    e.ready(enabled=False)
    cfg = e.mfa.update_config({"enabled": True, "required_factors": ["usb", "face"]}, ADMIN)
    assert cfg["required_factors"] == ["usb", "face"]
    st = e.mfa.begin_login(e.path())
    assert st["state"] == "face_scan"
    final = e.wait(st["ticket"])
    assert final["state"] == "success"


def test_admin_policy_usb_and_pin_without_face(tmp_path):
    e = Env(tmp_path)
    e.ready(enabled=False)
    e.mfa.update_config({"enabled": True, "required_factors": ["usb", "pin"]}, ADMIN)
    st = e.mfa.begin_login(e.path())
    assert st["state"] == "usb_pin"
    final = e.mfa.verify_usb(st["ticket"], PIN)
    assert final["state"] == "success"


def test_admin_policy_usb_and_fingerprint_uses_wbf_adapter(tmp_path, monkeypatch):
    from netsentinel.mfa import fingerprint
    e = Env(tmp_path)
    e.ready(enabled=False)
    e.db.execute(
        "INSERT INTO fingerprint_bindings (username,windows_sid,bound_at,bound_by) VALUES (?,?,?,?)",
        ("alice", "S-1-5-21-test", "2026-01-01T00:00:00+00:00", "alice"),
    )
    monkeypatch.setattr(fingerprint, "verify_bound_user", lambda sid, timeout=45: sid == "S-1-5-21-test")
    e.mfa.update_config({"enabled": True, "required_factors": ["usb", "fingerprint"]}, ADMIN)
    st = e.mfa.begin_login(e.path())
    final = e.wait(st["ticket"])
    assert final["state"] == "success"
    assert any(a["stage"] == "fingerprint" and a["result"] == "success" for a in e.mfa.recent_attempts())


def test_admin_policy_rejects_usb_only_and_non_admin(tmp_path):
    e = Env(tmp_path)
    with pytest.raises(MfaError, match="at least one additional"):
        e.mfa.update_config({"required_factors": ["usb"]}, ADMIN)
    with pytest.raises(MfaError, match="administrator"):
        e.mfa.update_config({"required_factors": ["usb", "fingerprint"]},
                            {"username": "bob", "role": "analyst"})



def test_admin_policy_all_four_factors_run_in_order(tmp_path, monkeypatch):
    from netsentinel.mfa import fingerprint
    e = Env(tmp_path)
    e.ready(enabled=False)
    e.db.execute(
        "INSERT INTO fingerprint_bindings (username,windows_sid,bound_at,bound_by) VALUES (?,?,?,?)",
        ("alice", "S-1-5-21-test", "2026-01-01T00:00:00+00:00", "alice"),
    )
    monkeypatch.setattr(fingerprint, "verify_bound_user", lambda sid, timeout=45: sid == "S-1-5-21-test")
    e.mfa.update_config({"enabled": True, "required_factors": ["usb", "pin", "fingerprint", "face"]}, ADMIN)
    st = e.mfa.begin_login(e.path())
    assert st["state"] == "usb_pin"
    st = e.mfa.verify_usb(st["ticket"], PIN)
    assert st["state"] == "fingerprint_scan"
    final = e.wait(st["ticket"])
    assert final["state"] == "success"


def test_usb_removal_during_fingerprint_cannot_grant_access(tmp_path, monkeypatch):
    from threading import Event
    from netsentinel.mfa import fingerprint
    e = Env(tmp_path)
    e.ready(enabled=False)
    e.db.execute(
        "INSERT INTO fingerprint_bindings (username,windows_sid,bound_at,bound_by) VALUES (?,?,?,?)",
        ("alice", "S-1-5-21-test", "2026-01-01T00:00:00+00:00", "alice"),
    )
    entered, release = Event(), Event()
    def slow_verify(sid, timeout=45):
        entered.set()
        release.wait(3)
        return True
    monkeypatch.setattr(fingerprint, "verify_bound_user", slow_verify)
    e.mfa.update_config({"enabled": True, "required_factors": ["usb", "fingerprint"]}, ADMIN)
    st = e.mfa.begin_login(e.path())
    assert entered.wait(2)
    e.plug("A", False)
    release.set()
    final = e.wait(st["ticket"])
    assert final["state"] == "cancelled"

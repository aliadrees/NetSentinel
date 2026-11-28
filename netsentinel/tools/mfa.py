"""Console administration for USB + face authentication (works even when you cannot log in to the dashboard).

    python -m netsentinel.tools.mfa status
    python -m netsentinel.tools.mfa devices
    python -m netsentinel.tools.mfa revoke USB-XXXXXXXXXXXXXXXX [--reason lost]
    python -m netsentinel.tools.mfa disable            # BREAK-GLASS: turn USB + face login off (needs local console access)
    python -m netsentinel.tools.mfa new-codes alice    # print fresh one-time recovery codes for an admin
    python -m netsentinel.tools.mfa face-test          # print live liveness/face metrics from the webcam to tune thresholds
    python -m netsentinel.tools.mfa startup show|enable|disable

Anyone who can run this on the NetSentinel PC already controls the machine and the database; every action is written
to the audit log. Add --db PATH to point at a specific database file.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _service(db_path):
    from netsentinel.auth import AuthService
    from netsentinel.config import get_settings
    from netsentinel.db.database import Database
    from netsentinel.mfa.service import MfaService
    s = get_settings()
    db = Database(db_path or s.db_path)
    return db, MfaService(db, s, AuthService(db))


def _admin(db, name=None):
    rows = db.query("SELECT username, role FROM users WHERE role='admin' AND disabled=0 AND (? IS NULL OR username=? COLLATE NOCASE)", (name, name))
    if not rows:
        sys.exit("no such active administrator")
    return rows[0]


def startup(action: str) -> int:
    folder = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    bat = os.path.join(folder, "NetSentinel.bat")
    cmd = f'cd /d "{ROOT}" && "{sys.executable}" run.py'
    task = f'schtasks /Create /TN "NetSentinel" /SC ONLOGON /RL HIGHEST /TR "cmd /c \\"cd /d {ROOT} && {sys.executable} run.py\\"" '
    if action == "show":
        print("NetSentinel does NOT start automatically unless you choose to. Options (nothing is installed by 'show'):\n")
        print(f"1) Per-user Startup folder (no admin needed; packet capture will lack Administrator rights):\n   python -m netsentinel.tools.mfa startup enable\n   creates {bat}\n")
        print(f"2) Task Scheduler with elevated rights (needed for live capture) - run in an Administrator prompt:\n   {task}\n   remove with: schtasks /Delete /TN NetSentinel /F\n")
        print("USB detection only works while NetSentinel is running; nothing authenticates while it is closed.")
        return 0
    if os.name != "nt":
        print("Startup integration is Windows-only.")
        return 1
    if action == "enable":
        if input(f"Create {bat} so NetSentinel starts when you sign in to Windows? Type YES to confirm: ").strip() != "YES":
            print("Cancelled; nothing changed.")
            return 1
        os.makedirs(folder, exist_ok=True)
        with open(bat, "w") as f:
            f.write("@echo off\n" + cmd + "\n")
        print("Created", bat, "- remove it with: python -m netsentinel.tools.mfa startup disable")
        return 0
    if action == "disable":
        if os.path.exists(bat):
            os.remove(bat)
            print("Removed", bat)
        else:
            print("No startup entry found.")
        return 0
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["status", "devices", "revoke", "disable", "new-codes", "face-test", "startup"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("--reason", default="revoked from console")
    ap.add_argument("--db")
    a = ap.parse_args()
    if a.cmd == "startup":
        return startup(a.arg or "show")
    db, svc = _service(a.db)
    if a.cmd == "status":
        print(json.dumps({"config": svc.get_config(), "admins": [svc.user_status(r["username"]) for r in
                                                                   db.query("SELECT username FROM users WHERE role='admin'")]}, indent=1))
    elif a.cmd == "devices":
        for d in svc.list_devices():
            print(f"{d['device_id']}  {d['status']:8}  {d['username']:12}  {d['name']}")
    elif a.cmd == "revoke":
        if not a.arg:
            sys.exit("usage: revoke <device_id>")
        svc.revoke_device(_admin(db), a.arg, a.reason)
        db.audit("console", "mfa.console_revoke", a.arg)
        print("revoked", a.arg)
    elif a.cmd == "disable":
        admin = _admin(db)
        now = "console"
        db.execute("INSERT INTO mfa_config (key,value,updated_at) VALUES ('enabled','false',datetime('now')) "
                   "ON CONFLICT(key) DO UPDATE SET value='false', updated_at=excluded.updated_at")
        db.audit("console", "mfa.console_disabled", None, {"by_os_user": getpass.getuser()})
        print("USB + face login is now DISABLED. Sign in with your password, then re-enable it in Security Settings.")
    elif a.cmd == "new-codes":
        admin = _admin(db, a.arg)
        db.audit("console", "mfa.console_new_codes", admin["username"])
        print("\n".join(svc.generate_recovery_codes(admin)))
        print("\nShown once. Store offline. Older unused codes no longer work.")
    elif a.cmd == "face-test":
        import numpy as np
        from netsentinel.mfa import face as facemod, liveness
        from netsentinel.mfa.camera import CameraService
        eng, cam = svc._get_engine(), CameraService(int(getattr(svc.s, "camera_index", 0)))
        cam.open("face-test")
        print("sharpness  moire  glare  yaw    (real face should be: sharp>%.0f, moire<%.0f, glare<%.2f)" %
              (liveness.SHARPNESS_MIN, liveness.MOIRE_PEAK_MAX, liveness.GLARE_MAX))
        try:
            for _ in range(40):
                fr = cam.read()
                if fr is None:
                    continue
                fs = eng.detect(fr)
                if not fs:
                    print("no face")
                    continue
                x, y, w, h = fs[0].box
                m = liveness.frame_metrics(fr[max(y, 0):y + h, max(x, 0):x + w])
                print(f"{m['sharpness']:8.1f} {m['moire']:6.1f} {m['glare']:6.3f} {liveness.yaw_ratio(fs[0].landmarks):+.2f}")
        finally:
            cam.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

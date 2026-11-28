"""Manage dashboard users from the command line.

    python -m netsentinel.tools.users list
    python -m netsentinel.tools.users add alice --role analyst
    python -m netsentinel.tools.users passwd admin
    python -m netsentinel.tools.users unlock admin
    python -m netsentinel.tools.users disable alice
"""
from __future__ import annotations

import argparse
import getpass
import sys

from netsentinel.auth import AuthService
from netsentinel.config import get_settings
from netsentinel.db.database import Database


def _ask_password() -> str:
    a, b = getpass.getpass("New password: "), getpass.getpass("Repeat password: ")
    if a != b:
        sys.exit("passwords do not match")
    return a


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    a = sub.add_parser("add"); a.add_argument("username"); a.add_argument("--role", default="analyst", choices=["admin", "analyst"])
    for name in ("passwd", "unlock", "disable", "enable"):
        sub.add_parser(name).add_argument("username")
    args = ap.parse_args(argv)
    db = Database(get_settings().db_path)
    auth = AuthService(db)
    try:
        if args.cmd == "list":
            for u in auth.list_users():
                print(f"{u['username']:20} {u['role']:8} last login: {u['last_login'] or 'never'}{'  [DISABLED]' if u['disabled'] else ''}")
        elif args.cmd == "add":
            auth.create_user(args.username, _ask_password(), args.role, actor="cli")
            print("user created")
        elif args.cmd == "passwd":
            auth.set_password(args.username, _ask_password(), actor="cli")
            print("password changed")
        elif args.cmd == "unlock":
            db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE username=? COLLATE NOCASE", (args.username,))
            db.audit("cli", "user.unlocked", args.username)
            print("unlocked")
        else:
            db.execute("UPDATE users SET disabled=? WHERE username=? COLLATE NOCASE", (1 if args.cmd == "disable" else 0, args.username))
            db.audit("cli", f"user.{args.cmd}d", args.username)
            print(args.cmd + "d")
    except ValueError as ex:
        sys.exit(f"error: {ex}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

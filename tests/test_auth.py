import time

import pytest

from netsentinel.auth import AuthService, hash_password, password_problem, verify_password


@pytest.fixture
def auth(db):
    return AuthService(db, max_failures=3, lockout_seconds=60, session_seconds=30)


def test_hash_is_salted_and_verifies():
    h1, h2 = hash_password("Secret123"), hash_password("Secret123")
    assert h1 != h2 and "Secret123" not in h1
    assert verify_password("Secret123", h1) and not verify_password("secret123", h1)
    assert not verify_password("x", "garbage")


def test_password_policy():
    assert password_problem("short1A")
    assert password_problem("alllowercase1")
    assert password_problem("NoDigitsHere")
    assert password_problem("Good-Pass-1") is None


def test_login_success_and_wrong_password(auth, db):
    auth.create_user("alice", "Passw0rd-ok", "admin")
    bad = auth.login("alice", "wrong")
    assert not bad["ok"] and "invalid" in bad["error"]
    assert not auth.login("nobody", "Passw0rd-ok")["ok"]            # same message: no user enumeration
    assert auth.login("nobody", "x")["error"] == bad["error"]
    good = auth.login("ALICE", "Passw0rd-ok", "10.0.0.5")           # user names are case-insensitive
    assert good["ok"] and good["role"] == "admin"
    assert auth.session(good["token"])["username"] == "alice"
    actions = [a["action"] for a in db.recent_audit()]
    assert "auth.login_success" in actions and "auth.login_failed" in actions
    assert "Passw0rd-ok" not in str(db.recent_audit())                # secrets never reach the audit log


def test_lockout_after_repeated_failures_and_notification(db):
    notified = []
    auth = AuthService(db, max_failures=3, lockout_seconds=60, on_lockout=lambda u, c: notified.append((u, c)))
    auth.create_user("bob", "Passw0rd-ok")
    for _ in range(3):
        assert not auth.login("bob", "nope", "1.2.3.4")["ok"]
    assert notified == [("bob", "1.2.3.4")]
    locked = auth.login("bob", "Passw0rd-ok")                       # even the right password is refused while locked
    assert not locked["ok"] and "locked" in locked["error"]
    db.execute("UPDATE users SET locked_until=? WHERE username='bob'", (time.time() - 1,))
    assert auth.login("bob", "Passw0rd-ok")["ok"]


def test_session_expiry_logout_and_password_change(auth):
    auth.create_user("carol", "Passw0rd-ok", "analyst")
    tok = auth.login("carol", "Passw0rd-ok")["token"]
    assert auth.session(tok)["role"] == "analyst"
    auth._sessions[tok]["last"] -= 100                              # idle longer than session_seconds
    assert auth.session(tok) is None
    tok = auth.login("carol", "Passw0rd-ok")["token"]
    auth.set_password("carol", "New-Passw0rd-2", "carol")
    assert auth.session(tok) is None                                # old sessions are closed
    assert not auth.login("carol", "Passw0rd-ok")["ok"] and auth.login("carol", "New-Passw0rd-2")["ok"]
    t2 = auth.login("carol", "New-Passw0rd-2")["token"]
    auth.logout(t2)
    assert auth.session(t2) is None and auth.session("forged-token") is None


def test_initial_admin_generated_once(db, monkeypatch):
    monkeypatch.delenv("NS_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("NS_ADMIN_USER", raising=False)
    auth = AuthService(db)
    creds = auth.ensure_initial_admin()
    assert creds and creds.startswith("admin / ")
    assert auth.ensure_initial_admin() is None                       # never regenerated
    pw = creds.split(" / ")[1]
    res = auth.login("admin", pw)
    assert res["ok"] and res["must_change_password"]                 # temporary password must be changed


def test_initial_admin_from_env(db, monkeypatch):
    monkeypatch.setenv("NS_ADMIN_USER", "boss")
    monkeypatch.setenv("NS_ADMIN_PASSWORD", "Boss-Pass-123")
    auth = AuthService(db)
    assert auth.ensure_initial_admin() is None
    res = auth.login("boss", "Boss-Pass-123")
    assert res["ok"] and not res["must_change_password"]


def test_rejects_bad_usernames_and_duplicates(auth):
    with pytest.raises(ValueError):
        auth.create_user("a b", "Passw0rd-ok")
    auth.create_user("dave", "Passw0rd-ok")
    with pytest.raises(ValueError):
        auth.create_user("DAVE", "Passw0rd-ok")

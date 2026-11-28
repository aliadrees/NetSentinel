import os
import time

import pytest

from netsentinel.agents.emailer import EmailAlertAgent
from netsentinel.agents.fim import FileIntegrityAgent, is_sensitive, severity_for
from netsentinel.config import Settings
from netsentinel.db.database import Database

_clock = [time.time() - 1000]


def put(path, text="data", sub=None):
    """Write a file with an old, always-different mtime (so the 'still being written' guard does not skip it)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    _clock[0] += 5
    os.utime(path, (_clock[0], _clock[0]))


@pytest.fixture
def env(tmp_path):
    watch = tmp_path / "watched"
    watch.mkdir()
    s = Settings(db_path=str(tmp_path / "f.db"), smtp_user="sender@example.com", smtp_password="app-password-123",
                 admin_email="admin@example.com", smtp_retries=1, fim_paths=[str(watch)], fim_email_min_gap_seconds=0,
                 fim_full_hash_seconds=10 ** 9)
    db = Database(s.db_path)
    sent = []
    mailer = EmailAlertAgent(db, s, sender=sent.append)
    return watch, s, db, FileIntegrityAgent(db, s, mailer), sent


def kinds(changes):
    return sorted((c["change_type"], os.path.basename(c["path"])) for c in changes)


def test_first_scan_is_silent_baseline(env):
    watch, s, db, fim, sent = env
    put(str(watch / "a.txt"))
    assert fim.scan_once() == [] and sent == []
    assert db.query("SELECT COUNT(*) n FROM fim_baseline")[0]["n"] == 1
    assert fim.scan_once() == []                                     # nothing changed -> nothing reported


def test_detects_create_modify_delete_in_subfolders_and_emails(env):
    watch, s, db, fim, sent = env
    put(str(watch / "keep.txt"), "one")
    put(str(watch / "sub" / "deep" / "gone.txt"), "bye")
    fim.scan_once()
    put(str(watch / "keep.txt"), "TAMPERED")
    os.remove(watch / "sub" / "deep" / "gone.txt")
    put(str(watch / "sub" / "new.txt"), "hello new")
    ch = fim.scan_once()
    assert kinds(ch) == [("created", "new.txt"), ("deleted", "gone.txt"), ("modified", "keep.txt")]
    assert len(sent) == 1                                            # ONE digest for the whole scan
    body = sent[0].get_body(preferencelist=("plain",)).get_content()
    assert "keep.txt" in body and "gone.txt" in body and "new.txt" in body
    assert sent[0]["To"] == "admin@example.com" and "FILE CHANGE" in sent[0]["Subject"]
    assert {r["email_status"] for r in fim.recent()} == {"Sent"}
    assert fim.scan_once() == []                                     # baseline moved forward: no repeat alerts


def test_rename_is_detected_as_one_change(env):
    watch, s, db, fim, sent = env
    put(str(watch / "report.docx"), "contents")
    fim.scan_once()
    os.rename(watch / "report.docx", watch / "report_old.docx")
    ch = fim.scan_once()
    assert kinds(ch) == [("renamed", "report_old.docx")]
    assert os.path.basename(ch[0]["old_path"]) == "report.docx"


def test_content_change_with_preserved_mtime_caught_by_full_hash(env):
    watch, s, db, fim, sent = env
    f = str(watch / "secret.txt")
    put(f, "AAAA")
    fim.scan_once()
    st = os.stat(f)
    with open(f, "w") as h:
        h.write("BBBB")                                              # same size ...
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))                 # ... and same timestamp
    assert fim.scan_once() == []                                     # cheap stat check cannot see it
    s.fim_full_hash_seconds = 0                                      # full-hash pass is due
    ch = fim.scan_once()
    assert kinds(ch) == [("modified", "secret.txt")] and ch[0]["details"]["mtime_preserved"]


def test_excluded_files_and_folders_are_ignored(env):
    watch, s, db, fim, sent = env
    put(str(watch / "a.txt"))
    fim.scan_once()
    put(str(watch / "x.tmp")); put(str(watch / "__pycache__" / "m.pyc")); put(str(watch / "app.log"))
    assert fim.scan_once() == [] and sent == []


def test_email_rate_limit_keeps_changes_for_next_digest(env):
    watch, s, db, fim, sent = env
    s.fim_email_min_gap_seconds = 3600
    put(str(watch / "a.txt"))
    fim.scan_once()
    put(str(watch / "b.txt")); fim.scan_once()
    assert len(sent) == 1
    put(str(watch / "c.txt")); fim.scan_once()
    assert len(sent) == 1 and fim.snapshot()["pending_email"] == 1   # held back, not lost
    fim._last_mail = 0
    fim.scan_once()
    assert len(sent) == 2 and "c.txt" in sent[1].get_body(preferencelist=("plain",)).get_content()


def test_mass_change_escalates_to_critical(env):
    watch, s, db, fim, sent = env
    put(str(watch / "seed.txt"))
    fim.scan_once()
    for i in range(25):
        put(str(watch / f"f{i}.txt"), str(i))
    ch = fim.scan_once()
    assert len(ch) == 25 and {c["severity"] for c in ch} == {"Critical"}


def test_min_severity_filters_email(env):
    watch, s, db, fim, sent = env
    s.fim_alert_min_severity = "High"
    put(str(watch / "a.txt")); put(str(watch / "tool.exe"), "x")
    fim.scan_once()
    put(str(watch / "b.txt")); os.remove(watch / "tool.exe")        # created txt = Low, deleted exe = High
    fim.scan_once()
    assert len(sent) == 1
    status = {os.path.basename(r["path"]): r["email_status"] for r in fim.recent()}
    assert status == {"b.txt": "Below threshold", "tool.exe": "Sent"}


def test_without_smtp_changes_are_stored_but_marked(tmp_path):
    watch = tmp_path / "w"; watch.mkdir()
    s = Settings(db_path=str(tmp_path / "n.db"), fim_paths=[str(watch)], smtp_user="", smtp_password="", admin_email="")   # ignore any real .env
    db = Database(s.db_path)
    fim = FileIntegrityAgent(db, s, EmailAlertAgent(db, s, sender=lambda m: None))
    put(str(watch / "a.txt")); fim.scan_once()
    put(str(watch / "b.txt")); fim.scan_once()
    assert fim.recent()[0]["email_status"] == "NotConfigured"


def test_removing_a_watched_path_drops_its_baseline(env):
    watch, s, db, fim, sent = env
    put(str(watch / "a.txt")); fim.scan_once()
    s.fim_paths = []
    fim.scan_once()
    assert db.query("SELECT COUNT(*) n FROM fim_baseline")[0]["n"] == 0


def test_severity_rules():
    assert is_sensitive("C:/x/.env") and is_sensitive("a/run.ps1") and not is_sensitive("a/photo.jpg")
    assert severity_for("modified", "a/run.ps1") == "High" and severity_for("modified", "a/notes.txt") == "Medium"
    assert severity_for("deleted", "a.txt") == "High" and severity_for("created", "a.txt") == "Low"
    assert severity_for("renamed", "a/x.exe", "a/x.txt") == "High"

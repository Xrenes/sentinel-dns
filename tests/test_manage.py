"""The manage.py administration CLI."""
import manage
from dnscore import db
from dnscore.repositories import sessions, users
from dnscore.timeutil import now_ts


def test_create_user_and_reset_password(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SENTINEL_INSTANCE_DIR", str(tmp_path))
    monkeypatch.setenv("SENTINEL_SECRET_KEY", "t" * 40)
    answers = iter(["long-enough-1", "long-enough-1", "long-enough-2", "long-enough-2"])
    monkeypatch.setattr(manage.getpass, "getpass", lambda prompt: next(answers))

    assert manage.main(["create-user", "alice", "--role", "admin"]) == 0
    assert "Created admin account 'alice'" in capsys.readouterr().out
    assert manage.main(["reset-password", "alice"]) == 0
    assert manage.main(["reset-password", "nobody"]) == 1
    assert "does not exist" in capsys.readouterr().err


def test_reset_password_signs_out_existing_sessions(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_INSTANCE_DIR", str(tmp_path))
    monkeypatch.setenv("SENTINEL_SECRET_KEY", "t" * 40)
    answers = iter(["long-enough-1", "long-enough-1", "long-enough-2", "long-enough-2"])
    monkeypatch.setattr(manage.getpass, "getpass", lambda prompt: next(answers))
    assert manage.main(["create-user", "alice", "--role", "admin"]) == 0
    conn = db.connect(tmp_path / "sentinel.db")
    try:
        alice = users.get_credentials(conn, "alice")[0]
        token = sessions.create(conn, alice.id, "127.0.0.1", now_ts())
        assert manage.main(["reset-password", "alice"]) == 0
        assert sessions.resolve(conn, token, now_ts()) is None
    finally:
        conn.close()


def test_mismatched_passwords_are_rejected(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SENTINEL_INSTANCE_DIR", str(tmp_path))
    monkeypatch.setenv("SENTINEL_SECRET_KEY", "t" * 40)
    answers = iter(["long-enough-1", "different-pass"])
    monkeypatch.setattr(manage.getpass, "getpass", lambda prompt: next(answers))
    assert manage.main(["create-user", "bob"]) == 1
    assert "do not match" in capsys.readouterr().err

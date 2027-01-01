"""The first account of a new installation and the upgrade of existing ones."""

import logging
import re
import sqlite3

import pytest
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db, init_db


def accounts(path):
    with get_db(path) as conn:
        return [tuple(r) for r in conn.execute(
            "SELECT username, password_hash, must_change_password FROM users ORDER BY id")]


def test_new_install_prints_a_one_time_password_once(tmp_path, monkeypatch, capsys, caplog):
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    caplog.set_level(logging.DEBUG)
    path = str(tmp_path / "new.db")
    init_db(path)

    password = re.search(r"one-time password '([^']+)'", capsys.readouterr().out).group(1)
    [(name, password_hash, must_change)] = accounts(path)
    assert (name, must_change) == ("admin", 1)
    assert len(password) >= 16 and check_password_hash(password_hash, password)
    assert password not in caplog.text

    init_db(path)
    assert "one-time password" not in capsys.readouterr().out
    assert accounts(path) == [(name, password_hash, 1)]


@pytest.mark.parametrize("supplied,must_change", [("operator-chosen-pw", 0), ("admin", 1)])
def test_new_install_uses_the_supplied_password(tmp_path, monkeypatch, capsys,
                                                supplied, must_change):
    monkeypatch.setenv("ADMIN_PASSWORD", supplied)
    path = str(tmp_path / "new.db")
    init_db(path)

    [(_, password_hash, flag)] = accounts(path)
    assert check_password_hash(password_hash, supplied) and flag == must_change
    assert supplied not in capsys.readouterr().out


@pytest.mark.parametrize("username,password,must_change", [
    ("admin", "admin", 1),
    ("admin", "already-changed-pw", 0),
    ("operator", "operator-password", 0),  # no admin account is added back
])
def test_upgrade_keeps_accounts_and_flags_the_old_default(tmp_path, monkeypatch, capsys,
                                                         username, password, must_change):
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    path = str(tmp_path / "old.db")
    password_hash = generate_password_hash(password, method="pbkdf2:sha256")
    conn = sqlite3.connect(path)
    with conn:
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                     "username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL)")
        conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                     (username, password_hash))
    conn.close()

    init_db(path)

    assert accounts(path) == [(username, password_hash, must_change)]
    assert "one-time password" not in capsys.readouterr().out

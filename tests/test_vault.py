import os
import subprocess
import sys

import pytest

from config import Config
from services import vault

RECORD = ("managed_devices", "password", 7)


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    monkeypatch.setattr(Config, "SECRET_KEY", "vault-test-secret")
    return str(tmp_path / "vault.db")


@pytest.mark.parametrize("secret", ["hunter2", "", "pässwörd 🔑", "line1\nline2\n" * 500])
def test_round_trip(db_path, secret):
    stored = vault.encrypt(secret, *RECORD, db_path=db_path)
    assert stored.startswith(vault.PREFIX)
    assert vault.decrypt(stored, *RECORD, db_path=db_path) == secret


def test_stored_value_hides_the_secret_and_uses_a_new_nonce(db_path):
    first = vault.encrypt("hunter2", *RECORD, db_path=db_path)
    second = vault.encrypt("hunter2", *RECORD, db_path=db_path)
    assert "hunter2" not in first
    assert first != second


@pytest.mark.parametrize("record", [
    ("api_keys", "password", 7),
    ("managed_devices", "ssh_key", 7),
    ("managed_devices", "password", 8),
])
def test_value_moved_to_another_record_is_refused(db_path, record):
    stored = vault.encrypt("hunter2", *RECORD, db_path=db_path)
    with pytest.raises(vault.DecryptError, match="Enter the value again"):
        vault.decrypt(stored, *record, db_path=db_path)


def test_any_changed_character_is_refused(db_path):
    stored = vault.encrypt("hunter2", *RECORD, db_path=db_path)
    for index, char in enumerate(stored):
        changed = stored[:index] + ("A" if char != "A" else "B") + stored[index + 1:]
        with pytest.raises(vault.DecryptError):
            vault.decrypt(changed, *RECORD, db_path=db_path)


@pytest.mark.parametrize("value", [None, "", "hunter2", "v1:", "v1:AAAA", "v1:é", "v2:AAAA"])
def test_unreadable_values_are_refused(db_path, value):
    with pytest.raises(vault.DecryptError):
        vault.decrypt(value, *RECORD, db_path=db_path)


def test_changed_secret_key_is_refused(db_path, monkeypatch):
    stored = vault.encrypt("hunter2", *RECORD, db_path=db_path)
    monkeypatch.setattr(Config, "SECRET_KEY", "another-secret")
    with pytest.raises(vault.DecryptError):
        vault.decrypt(stored, *RECORD, db_path=db_path)


def test_empty_key_file_is_not_used(tmp_path, monkeypatch):
    monkeypatch.setattr(Config, "SECRET_KEY", "")
    (tmp_path / ".secret_key").write_text("")
    with pytest.raises(RuntimeError):
        vault.encrypt("hunter2", *RECORD, db_path=str(tmp_path / "vault.db"))


def test_separate_process_without_flask_app_reads_the_value(tmp_path, monkeypatch):
    """A worker that only knows the database path uses the generated key file."""
    monkeypatch.setattr(Config, "SECRET_KEY", "")
    db_path = str(tmp_path / "vault.db")
    stored = vault.encrypt("hunter2", *RECORD, db_path=db_path)
    assert (tmp_path / ".secret_key").is_file()

    env = dict(os.environ, DATABASE_PATH=db_path)
    env.pop("SECRET_KEY", None)
    code = ("import sys; from services import vault; "
            "print(vault.decrypt(sys.argv[1], 'managed_devices', 'password', 7))")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = subprocess.run([sys.executable, "-c", code, stored], cwd=root, env=env,
                            capture_output=True, text=True, timeout=60)
    assert result.stdout.strip() == "hunter2", result.stderr

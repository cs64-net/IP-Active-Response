"""Property 12: secrets are bound and unreadable (Requirements 12.1, 12.2, 12.3)."""
import sqlite3
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from database import get_db, init_db
from engine_fakes import add_device, make_db, query
from services import stored_secrets, vault

COLUMNS = tuple(stored_secrets.DEVICE_LABELS)
ELASTIC = ("app_settings", "elastic_api_key", 1)
# Checkpoint is left out: its cloud_credentials column holds a domain name, not a secret
DEVICE_TYPES = ("pfsense", "linux", "cisco_ios", "cisco_asa", "fortinet", "palo_alto",
                "unifi", "aws_waf", "azure_nsg", "gcp_firewall", "oci_nsg",
                "juniper_srx", "juniper_mx")

# The markers make a leak findable in the raw files: "-" never occurs in ciphertext.
# Some values look like vault output or are long enough to spill onto overflow pages.
secrets = st.builds(
    lambda prefix, body, repeat: f"{prefix}PLAIN-{body * repeat}-MARK",
    st.sampled_from(["", vault.PREFIX]),
    st.text(max_size=40),
    st.sampled_from([1, 1, 1, 200]),
)


def _damage(data, value: str) -> str:
    """Return *value* with one drawn change: a character replaced, added or cut off."""
    at = data.draw(st.integers(0, len(value) - 1), label="position")
    char = data.draw(st.sampled_from("ABQgw019+/=:v é"), label="character")
    kind = data.draw(st.sampled_from(["replace", "insert", "delete", "truncate", "append"]),
                     label="change")
    if kind == "replace":
        if char == value[at]:
            char = "B" if char == "A" else "A"
        return value[:at] + char + value[at + 1:]
    if kind == "insert":
        return value[:at] + char + value[at:]
    if kind == "delete":
        return value[:at] + value[at + 1:]
    if kind == "truncate":
        return value[:at]
    return value + char


def _store(db: str, device_type: str, values: dict, elastic: str, upgrade: bool) -> int:
    """Store the secrets of one device and the Elasticsearch key; return the device ID.

    With *upgrade* they are first written in clear, as the previous version did,
    and then encrypted by the start-up migration.
    """
    device_id = add_device(db, device_type)
    if not upgrade:
        values = stored_secrets.seal_device(values, device_id, device_type, db)
        elastic = stored_secrets.seal_elastic_key(elastic, db)
    with get_db(db) as conn:
        conn.execute(
            f"UPDATE managed_devices SET {', '.join(f'{c} = ?' for c in values)} WHERE id = ?",
            (*values.values(), device_id))
        conn.execute("UPDATE app_settings SET elastic_api_key = ?, secrets_scrubbed = ? "
                     "WHERE id = 1", (elastic, 0 if upgrade else 1))
    if upgrade:
        init_db(db)
    return device_id


@settings(max_examples=100, deadline=None)
@given(device_type=st.sampled_from(DEVICE_TYPES),
       values=st.dictionaries(st.sampled_from(COLUMNS), secrets, min_size=1),
       elastic=secrets, upgrade=st.booleans(), data=st.data())
def test_secrets_are_bound_and_unreadable(device_type, values, elastic, upgrade, data):
    """**Property 12: Secrets are bound and unreadable**

    **Validates: Requirements 12.1, 12.2, 12.3**
    """
    with tempfile.TemporaryDirectory() as folder, pytest.MonkeyPatch.context() as patch:
        db = make_db(Path(folder), patch)
        idle = sqlite3.connect(db)  # keeps the -wal file, so it can be searched too
        try:
            idle.execute("SELECT 1 FROM app_settings").fetchall()
            device_id = _store(db, device_type, values, elastic, upgrade)
            other_id = add_device(db, device_type)

            # The database holds only ciphertext
            files = b"".join(path.read_bytes() for path in Path(folder).glob("engine.db*"))
            assert b"PLAIN-" not in files and b"-MARK" not in files

            [device] = query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))
            stored = {("managed_devices", column, device_id): (device[column], value)
                      for column, value in values.items()}
            [app_settings] = query(db, "SELECT elastic_api_key FROM app_settings WHERE id = 1")
            stored[ELASTIC] = (app_settings["elastic_api_key"], elastic)

            # Every value decrypts to the original in its own record
            for record, (sealed, original) in stored.items():
                assert sealed.startswith(vault.PREFIX)
                assert vault.decrypt(sealed, *record, db_path=db) == original
            for column, value in values.items():
                assert stored_secrets.open_device_value(device, column, db) == value
            assert stored_secrets.open_elastic_key(stored[ELASTIC][0], db) == elastic

            # Any change to the ciphertext is refused
            record = data.draw(st.sampled_from(list(stored)), label="damaged record")
            damaged = _damage(data, stored[record][0])
            with pytest.raises(vault.DecryptError):
                vault.decrypt(damaged, *record, db_path=db)

            # A move to another row, column or table is refused
            source = data.draw(st.sampled_from(list(stored)), label="moved record")
            sealed = stored[source][0]
            table, column, row_id = source
            targets = [(table, column, other_id if table == "managed_devices" else 2),
                       ("api_keys", column, row_id)]
            targets += [("managed_devices", c, device_id) for c in COLUMNS if c != column]
            targets += [ELASTIC] if source != ELASTIC else []
            target = data.draw(st.sampled_from(targets), label="target record")
            with pytest.raises(vault.DecryptError):
                vault.decrypt(sealed, *target, db_path=db)

            # The application's own readers refuse it too
            if target == ELASTIC:
                with pytest.raises(vault.DecryptError):
                    stored_secrets.open_elastic_key(sealed, db)
            elif target[0] == "managed_devices":
                moved = {"id": target[2], "device_type": device_type, target[1]: sealed}
                with pytest.raises(stored_secrets.SecretError):
                    stored_secrets.open_device_value(moved, target[1], db)
        finally:
            idle.close()

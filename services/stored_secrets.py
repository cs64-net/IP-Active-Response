"""Which stored values are secrets, and how they pass through the vault.

Database rows carry ciphertext everywhere in the application. A value is opened
only where a connection is made, so pages, queues and logs never hold it.
Empty values mean "no secret" and are stored as they are.
"""

import base64
import logging
import sqlite3

from clients import vendors
from clients.errors import DeviceError
from services import vault

logger = logging.getLogger(__name__)

DEVICE_LABELS = {
    "web_password": "web password",
    "ssh_password": "password",
    "enable_password": "enable password",
    "sudo_password": "sudo password",
    "ssh_key": "SSH key",
    "cloud_credentials": "API credentials",
}

_USED = {
    "pfsense": ("web_password",),
    "linux": ("ssh_password", "ssh_key", "sudo_password"),
    "cisco_ios": ("ssh_password", "enable_password"),
    "cisco_asa": ("ssh_password", "enable_password"),
    "unifi": ("ssh_password",),
    "juniper_srx": ("ssh_password",),
    "juniper_mx": ("ssh_password",),
    "checkpoint": ("ssh_password",),
    "aws_waf": ("cloud_credentials",),
    "azure_nsg": ("cloud_credentials",),
    "gcp_firewall": ("cloud_credentials",),
    "oci_nsg": ("cloud_credentials",),
}

_ELASTIC_KEY = ("app_settings", "elastic_api_key", 1)


class SecretError(DeviceError):
    """A device credential that cannot be decrypted, reported as a refused login."""

    def __init__(self, column: str):
        super().__init__("auth", f"The stored {DEVICE_LABELS[column]} cannot be decrypted. "
                                 "Enter it again in Edit Device.")


def _is_secret(column: str, device_type: str) -> bool:
    # A Check Point device keeps only its domain name in cloud_credentials
    return column in DEVICE_LABELS and not (
        column == "cloud_credentials" and device_type == "checkpoint")


def _used_columns(device: dict) -> tuple:
    """The secret columns needed to connect to *device*."""
    device_type = device.get("device_type")
    if device_type in ("fortinet", "palo_alto"):
        https = device.get("connection_protocol") == "https"
        return ("cloud_credentials",) if https else ("ssh_password",)
    if vendors.get(device_type):  # every secret field is kept in this one column
        return ("cloud_credentials",)
    return _USED.get(device_type, tuple(DEVICE_LABELS))


def seal_device(values: dict, device_id: int, device_type: str, db_path) -> dict:
    """Return the columns *values* of one device with their secrets encrypted."""
    return {
        column: vault.encrypt(value, "managed_devices", column, device_id, db_path)
        if value and _is_secret(column, device_type) else value
        for column, value in values.items()
    }


def open_device_value(device: dict, column: str, db_path):
    """Return one secret column of a device row in clear, or raise SecretError."""
    value = device.get(column)
    if not value or not _is_secret(column, device.get("device_type")):
        return value
    try:
        return vault.decrypt(value, "managed_devices", column, device.get("id"), db_path)
    except vault.DecryptError:
        raise SecretError(column) from None


def reveal(device: dict, db_path) -> dict:
    """A copy of a device row with the credentials it connects with in clear.

    For building a client only: never store, render or log the result.
    """
    return {**device, **{column: open_device_value(device, column, db_path)
                         for column in _used_columns(device) if column in device}}


def unreadable(device: dict, db_path) -> list:
    """Labels of the credentials of *device* that have to be entered again."""
    labels = []
    for column in _used_columns(device):
        try:
            open_device_value(device, column, db_path)
        except SecretError:
            labels.append(DEVICE_LABELS[column])
    return labels


def seal_elastic_key(value: str, db_path) -> str:
    return vault.encrypt(value, *_ELASTIC_KEY, db_path=db_path) if value else value


def open_elastic_key(value: str, db_path) -> str:
    """Return the Elasticsearch API key in clear; raises ``vault.DecryptError``."""
    return vault.decrypt(value, *_ELASTIC_KEY, db_path=db_path) if value else ""


def _is_ciphertext(value: str, column: str, table: str, row_id, db_path) -> bool:
    """Whether a stored value was written by the vault, under this key or another.

    The prefix alone proves nothing: a password may start with it. A value that
    decrypts for its record is ciphertext. One that does not, but has the exact
    shape the vault writes, was encrypted with a key that has since changed, or
    was damaged. It is left alone, because encrypting it again would later hand
    the old ciphertext to a device as the password.
    """
    if not value.startswith(vault.PREFIX):
        return False
    try:
        vault.decrypt(value, table, column, row_id, db_path)
        return True
    except vault.DecryptError:
        pass
    encoded = value[len(vault.PREFIX):]
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        return False
    # A nonce of 12 bytes and a tag of 16, in the one spelling the vault produces
    if len(raw) < 28 or base64.b64encode(raw).decode("ascii") != encoded:
        return False
    logger.warning("The stored secret %s.%s of record %s cannot be decrypted. "
                   "Enter it again.", table, column, row_id)
    return True


def _encrypt_stored(conn, db_path) -> int:
    """Encrypt every plaintext secret; return how many values changed."""
    changed = 0
    columns = tuple(DEVICE_LABELS)
    rows = conn.execute(
        f"SELECT id, device_type, {', '.join(columns)} FROM managed_devices").fetchall()
    for device_id, device_type, *values in rows:
        plain = {
            column: value for column, value in zip(columns, values)
            if value and _is_secret(column, device_type)
            and not _is_ciphertext(value, column, "managed_devices", device_id, db_path)
        }
        if plain:
            sealed = seal_device(plain, device_id, device_type, db_path)
            conn.execute(
                f"UPDATE managed_devices SET {', '.join(f'{c} = ?' for c in sealed)} "
                "WHERE id = ?", (*sealed.values(), device_id))
            changed += len(sealed)

    table, column, row_id = _ELASTIC_KEY
    row = conn.execute(f"SELECT {column} FROM {table} WHERE id = ?", (row_id,)).fetchone()
    if row and row[0] and not _is_ciphertext(row[0], column, table, row_id, db_path):
        conn.execute(f"UPDATE {table} SET {column} = ? WHERE id = ?",
                     (seal_elastic_key(row[0], db_path), row_id))
        changed += 1
    return changed


def encrypt_existing(conn, db_path) -> None:
    """Encrypt secrets stored in clear and remove every old copy of them.

    All values change in one transaction. The database is then rebuilt and the
    WAL truncated, because replaced values stay readable in free pages and old
    WAL frames. ``secrets_scrubbed`` is set only once both have succeeded, so an
    interrupted upgrade finishes at a later start. Safe to run on every start.

    Args:
        conn: A connection with no open transaction, before any worker starts.
    """
    conn.execute("BEGIN IMMEDIATE")
    changed = _encrypt_stored(conn, db_path)
    if changed:
        conn.execute("UPDATE app_settings SET secrets_scrubbed = 0 WHERE id = 1")
    [scrubbed] = conn.execute(
        "SELECT secrets_scrubbed FROM app_settings WHERE id = 1").fetchone()
    conn.commit()
    if changed:
        logger.info("Encrypted %d stored secret(s)", changed)
    if scrubbed:
        return

    try:
        conn.execute("VACUUM")
        busy = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
        reason = "another connection is using the database" if busy else None
    except sqlite3.OperationalError as error:
        reason = str(error)
    if reason:
        logger.error("Old plaintext secrets may remain in the database files: %s. "
                     "This is retried at the next start.", reason)
        return
    conn.execute("UPDATE app_settings SET secrets_scrubbed = 1 WHERE id = 1")
    conn.commit()

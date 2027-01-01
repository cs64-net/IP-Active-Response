"""Encryption of stored secrets (AES-256-GCM).

Each value is bound to its table, column and row ID, so a ciphertext copied to
another record does not decrypt. The key comes from the application secret key,
found from the database path, so background workers can use the vault without a
Flask application or request context.
"""

import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config import Config

PREFIX = "v1:"
_NONCE_BYTES = 12
_KEY_INFO = b"ip-active-response/vault/v1"


class DecryptError(Exception):
    """A stored secret cannot be read and has to be entered again."""


def encrypt(plaintext: str, table: str, column: str, row_id, db_path: str = None) -> str:
    """Return *plaintext* encrypted for one record."""
    nonce = os.urandom(_NONCE_BYTES)
    sealed = _cipher(db_path).encrypt(
        nonce, plaintext.encode(), _record(table, column, row_id))
    return PREFIX + base64.b64encode(nonce + sealed).decode("ascii")


def decrypt(value: str, table: str, column: str, row_id, db_path: str = None) -> str:
    """Return the secret held in *value*, which must belong to this record.

    Raises DecryptError for anything else, including an unencrypted value.
    """
    failure = DecryptError(
        f"The stored secret {table}.{column} of record {row_id} cannot be decrypted. "
        "Enter the value again.")
    if not isinstance(value, str) or not value.startswith(PREFIX):
        raise failure
    encoded = value[len(PREFIX):]
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise failure from None
    # Base64 ignores some trailing bits, so refuse any other spelling of the bytes
    if base64.b64encode(raw).decode("ascii") != encoded or len(raw) <= _NONCE_BYTES:
        raise failure
    try:
        return _cipher(db_path).decrypt(
            raw[:_NONCE_BYTES], raw[_NONCE_BYTES:], _record(table, column, row_id)).decode()
    except InvalidTag:
        raise failure from None


def _record(table: str, column: str, row_id) -> bytes:
    """Unambiguous associated data naming one record."""
    return json.dumps([table, column, str(row_id)]).encode()


def _cipher(db_path: str) -> AESGCM:
    # Imported here: security imports database, which will need the vault
    from security import load_secret_key

    secret = load_secret_key(Config.SECRET_KEY, db_path or Config.DATABASE_PATH)
    if not secret:
        raise RuntimeError("The application secret key is empty.")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=_KEY_INFO).derive(secret.encode())
    return AESGCM(key)

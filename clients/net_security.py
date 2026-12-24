"""Connection security for device clients: TLS, SSH host keys, legacy SSH.

Every option is off by default because most managed devices are internal and
self-signed. Each can be enabled for all devices (Settings page) or per device.
"""

import functools
import hashlib
import os

import paramiko
from cryptography.hazmat.primitives import hashes
from paramiko.kex_gex import KexGexSHA256
from paramiko.kex_group14 import KexGroup14SHA256

from config import Config
from database import get_db

GLOBAL_SETTINGS = ("verify_tls", "verify_ssh_host_key", "ssh_legacy_algorithms")


def global_settings() -> dict:
    with get_db(Config.DATABASE_PATH) as conn:
        row = conn.execute(
            f"SELECT {', '.join(GLOBAL_SETTINGS)} FROM app_settings WHERE id = 1"
        ).fetchone()
    return {name: bool(row and row[name]) for name in GLOBAL_SETTINGS}


def tls_verify(device: dict) -> bool:
    return bool(device.get("verify_identity")) or global_settings()["verify_tls"]


def apply_security(client, device: dict):
    """Set the effective security options on a device client and return it."""
    options = global_settings()
    own = bool(device.get("verify_identity"))
    client.verify_tls = client.verify_ssl = own or options["verify_tls"]
    client.verify_identity = own or options["verify_ssh_host_key"]
    client.legacy_ssh = bool(device.get("ssh_legacy")) or options["ssh_legacy_algorithms"]
    return client


# ── Legacy SHA-1 SSH ──
# Paramiko 5 removed SHA-1. These classes restore it for devices that opt in,
# without changing Paramiko's behaviour for any other connection.

class _Group14SHA1(KexGroup14SHA256):
    name = "diffie-hellman-group14-sha1"
    hash_algo = hashlib.sha1


class _Group1SHA1(_Group14SHA1):
    name = "diffie-hellman-group1-sha1"
    # RFC 2409 Oakley group 2 (1024 bit)
    P = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)


class _GexSHA1(KexGexSHA256):
    name = "diffie-hellman-group-exchange-sha1"
    hash_algo = hashlib.sha1


class LegacyRSAKey(paramiko.RSAKey):
    HASHES = {**paramiko.RSAKey.HASHES, "ssh-rsa": hashes.SHA1}


class LegacyTransport(paramiko.Transport):
    """Transport that also offers SHA-1 algorithms, after all modern ones."""

    _kex_info = {**paramiko.Transport._kex_info,
                 _Group14SHA1.name: _Group14SHA1,
                 _Group1SHA1.name: _Group1SHA1,
                 _GexSHA1.name: _GexSHA1}
    _key_info = {**paramiko.Transport._key_info,
                 "rsa-sha2-256": LegacyRSAKey, "rsa-sha2-512": LegacyRSAKey,
                 "ssh-rsa": LegacyRSAKey}
    _preferred_kex = (*paramiko.Transport._preferred_kex,
                      _GexSHA1.name, _Group14SHA1.name, _Group1SHA1.name)
    _preferred_keys = (*paramiko.Transport._preferred_keys, "ssh-rsa")
    _preferred_pubkeys = (*paramiko.Transport._preferred_pubkeys, "ssh-rsa")

    def auth_publickey(self, username, key, event=None):
        # Keys are loaded as plain RSAKey, which cannot make ssh-rsa signatures
        if type(key) is paramiko.RSAKey:
            key.__class__ = LegacyRSAKey
        try:
            return super().auth_publickey(username, key, event)
        except paramiko.AuthenticationException:
            if type(key) is not LegacyRSAKey or not self.is_active():
                raise
            # Old servers reject rsa-sha2 signatures; retry this one with SHA-1
            self._preferred_pubkeys = ("ssh-rsa",)
            return super().auth_publickey(username, key, event)


def known_hosts_path() -> str:
    """known_hosts file stored next to the database (persists in Docker)."""
    return os.environ.get("KNOWN_HOSTS_PATH") or os.path.join(
        os.path.dirname(os.path.abspath(Config.DATABASE_PATH)), "known_hosts"
    )


def forget_host_keys() -> None:
    """Delete all pinned SSH host keys; they are learned again on next use."""
    if os.path.isfile(known_hosts_path()):
        os.remove(known_hosts_path())


def apply_host_key_policy(client: paramiko.SSHClient, verify: bool = False,
                          legacy: bool = False) -> None:
    """Configure an SSHClient before ``connect``.

    With *verify*, a host key is trusted on first use and a later change is
    rejected. With *legacy*, SHA-1 algorithms are offered as a last resort.
    """
    if verify:
        path = known_hosts_path()
        with open(path, "a", encoding="utf-8"):
            pass
        client.load_host_keys(path)
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    if legacy:
        client.connect = functools.partial(client.connect, transport_factory=LegacyTransport)

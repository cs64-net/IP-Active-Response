"""SSH host key handling shared by the device clients."""

import os

import paramiko

from config import Config


def known_hosts_path() -> str:
    """known_hosts file stored next to the database (persists in Docker)."""
    return os.environ.get("KNOWN_HOSTS_PATH") or os.path.join(
        os.path.dirname(os.path.abspath(Config.DATABASE_PATH)), "known_hosts"
    )


def apply_host_key_policy(client: paramiko.SSHClient, verify: bool = False) -> None:
    """Accept any host key unless *verify* is set for the device.

    With *verify*, the key is trusted on first use and a later change is
    rejected. To accept a legitimately changed key, delete that host's line
    from the known_hosts file or untick the device setting.
    """
    if verify:
        path = known_hosts_path()
        with open(path, "a", encoding="utf-8"):
            pass
        client.load_host_keys(path)
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

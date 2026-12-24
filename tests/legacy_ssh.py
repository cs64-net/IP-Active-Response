"""Manual check against old-style SSH servers (run by tests/legacy_ssh.ps1)."""
import io
import os
import sys

from clients.linux_client import LinuxClient

host = sys.argv[1]
key = open("/out/legacy_key").read()
for port, label in ((2201, "group14-sha1"), (2202, "group1-sha1"), (2203, "gex-sha1")):
    for auth in ("password", "key"):
        for legacy in (False, True):
            client = LinuxClient(host, port, "root", password="testpass" if auth == "password" else None,
                                 key_content=key if auth == "key" else None)
            client.legacy_ssh = legacy
            try:
                client._get_ssh_client().close()
                result = "connected"
            except Exception as exc:
                result = f"failed ({type(exc).__name__}: {str(exc)[:60]})"
            print(f"{label:13} {auth:8} legacy={legacy!s:5} {result}")

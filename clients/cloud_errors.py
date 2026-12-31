"""Failure reporting shared by the cloud device clients.

Each client passes its own ``kind_of(exc)``, which maps the exceptions of its
SDK to one of ``clients.errors.KINDS``.
"""

from clients.base_client import ProbeResult
from clients.errors import DeviceError

# Kinds that would fail every remaining IP too, so the bulk call stops
CALL_LEVEL = ("unreachable", "timeout", "auth", "config")


def device_error(kind: str, message: str, results: dict) -> DeviceError:
    """A DeviceError carrying the outcomes known so far in a bulk call."""
    return DeviceError(kind, message, success=results["success"],
                       skipped=results["skipped"], failed=results["failed"])


def probe_cloud(check, kind_of) -> ProbeResult:
    """Run *check*, which calls the cloud API, and report how it went."""
    try:
        check()
    except Exception as exc:
        kind = kind_of(exc)
        return ProbeResult(kind != "unreachable", kind,
                           f"Health check failed: {exc}")
    return ProbeResult(True, None, "")

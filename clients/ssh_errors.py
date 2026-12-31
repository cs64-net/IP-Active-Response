"""Failure classification shared by the SSH device clients."""

import socket

import paramiko
from paramiko.ssh_exception import IncompatiblePeer

from clients.base_client import ProbeResult
from clients.errors import DeviceError


def _kind(exc: Exception, connecting: bool) -> str:
    text = str(exc).lower()
    if isinstance(exc, (paramiko.BadHostKeyException, IncompatiblePeer)):
        return "config"
    if isinstance(exc, paramiko.AuthenticationException):
        return "timeout" if "timeout" in text else "auth"
    if isinstance(exc, (FileNotFoundError, PermissionError)):
        return "config"  # a local key file, not the network
    if isinstance(exc, socket.timeout):
        return "unreachable" if connecting else "timeout"
    if isinstance(exc, (OSError, EOFError)):  # includes NoValidConnectionsError
        return "unreachable"
    if isinstance(exc, paramiko.SSHException):
        if any(s in text for s in ("protocol banner", "not active", "channel closed")):
            return "unreachable"
        if "timeout" in text:
            return "timeout"
        if "negotiation failed" in text:
            return "config"
        if "no authentication methods" in text:
            return "auth"
    return "rejected"


def device_error(exc: Exception, message: str, *, connecting: bool = False) -> DeviceError:
    """Turn *exc* into a DeviceError. *connecting* means no session exists yet."""
    if isinstance(exc, DeviceError):
        return exc
    return DeviceError(_kind(exc, connecting), f"{message}: {exc}")


def bulk_error(exc: Exception, message: str, results: dict) -> DeviceError:
    """A DeviceError carrying the outcomes known before a bulk call failed."""
    error = device_error(exc, message)
    error.success = list(results["success"])
    error.skipped = list(results.get("skipped", []))
    error.failed = results["failed"] + error.failed
    return error


def probe_session(check, message: str) -> ProbeResult:
    """Run *check*, which logs in to the device, and report how it went."""
    try:
        check()
    except Exception as e:
        error = device_error(e, message)
        return ProbeResult(error.kind != "unreachable", error.kind, str(error))
    return ProbeResult(True, None, "")

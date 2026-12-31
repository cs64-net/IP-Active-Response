"""Failure classification shared by the HTTP device clients."""

import requests

from clients.base_client import ProbeResult
from clients.errors import DeviceError

AUTH_STATUSES = (401, 403)


def error_kind(exc: BaseException) -> str:
    """Failure kind of *exc*, looking through the errors it was raised from."""
    while exc.__cause__ is not None and not isinstance(exc, requests.RequestException):
        exc = exc.__cause__
    exceptions = requests.exceptions
    if isinstance(exc, exceptions.SSLError):  # subclasses ConnectionError
        return "config"
    if isinstance(exc, exceptions.ReadTimeout):
        return "timeout"
    if isinstance(exc, (exceptions.ConnectionError, exceptions.ChunkedEncodingError)):
        return "unreachable"  # includes ConnectTimeout
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return "auth" if status in AUTH_STATUSES else "rejected"


def http_error(exc: Exception, message: str, results: dict = None) -> DeviceError:
    """Turn *exc* into a DeviceError, carrying the outcomes in *results*."""
    error = exc if isinstance(exc, DeviceError) else DeviceError(
        error_kind(exc), f"{message}: {exc}")
    if results is not None:
        error.success = list(results.get("success", []))
        error.skipped = list(results.get("skipped", []))
        error.failed = list(results.get("failed", []))
    return error


def probe_call(check, message: str) -> ProbeResult:
    """Run *check*, which calls the device, and report how it went."""
    try:
        check()
    except Exception as e:
        error = http_error(e, message)
        return ProbeResult(error.kind != "unreachable", error.kind, str(error))
    return ProbeResult(True, None, "")

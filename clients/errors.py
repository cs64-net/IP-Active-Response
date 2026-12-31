"""Failure kinds reported by device clients."""

KINDS = ("unreachable", "timeout", "auth", "config", "capacity", "rejected")


class DeviceError(Exception):
    """A call-level device failure.

    ``success``, ``skipped`` and ``failed`` hold the IPs whose outcome was
    known before the failure. The message must not contain credentials.
    """

    def __init__(self, kind: str, message: str = "", *,
                 success=None, skipped=None, failed=None):
        if kind not in KINDS:
            raise ValueError(f"unknown failure kind: {kind!r}")
        super().__init__(message or kind)
        self.kind = kind
        self.success = list(success or [])
        self.skipped = list(skipped or [])
        self.failed = list(failed or [])

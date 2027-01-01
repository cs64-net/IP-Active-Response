"""Ranges, defaults, reading and validation of the engine settings (Requirement 17).

Every setting here is a whole number stored in the ``app_settings`` column of the
same name.
"""

import logging
import re
from typing import NamedTuple

from database import get_db

logger = logging.getLogger(__name__)


class Setting(NamedTuple):
    default: int
    minimum: int
    maximum: int
    label: str
    unit: str
    explanation: str


# The one list of settings: the Settings page takes its text from here
SETTINGS = {
    "monitor_interval": Setting(
        300, 30, 86400, "Monitor interval", "seconds",
        "How often a reachable device is checked."),
    "offline_max_check_interval": Setting(
        3600, 60, 86400, "Longest offline check interval", "seconds",
        "An offline device is checked less and less often, up to this delay."),
    "check_timeout": Setting(
        10, 1, 60, "Check timeout", "seconds",
        "How long to wait for an on-premises device to answer a reachability check."),
    "offline_failure_threshold": Setting(
        1, 1, 10, "Offline failure threshold", "failed checks",
        "Checks that must fail in a row before a device is marked offline."),
    "full_resync_after_offline_hours": Setting(
        24, 0, 720, "Full resync after an outage", "hours",
        "A device offline at least this long gets the whole blocklist again, "
        "in case it lost its rules. 0 disables."),
    "full_resync_interval_hours": Setting(
        24, 0, 720, "Periodic full resync", "hours",
        "Each device gets the whole blocklist again this often. 0 disables."),
    "status_summary_threshold": Setting(
        20, 1, 500, "Status summary threshold", "devices",
        "With more devices than this, status views show counts instead of lists."),
    "max_retry_attempts": Setting(
        3, 1, 20, "Maximum attempts", "attempts",
        "How many times work for a reachable device is tried before it fails."),
    "retry_backoff_base": Setting(
        30, 5, 3600, "First retry delay", "seconds",
        "Wait before the first retry. It doubles each time, up to 3600 seconds."),
    "reconciliation_interval": Setting(
        900, 60, 86400, "Reconciliation interval", "seconds",
        "How often devices are compared with the blocklist and missed work is queued."),
    "audit_retention_days": Setting(
        90, 1, 3650, "Audit retention", "days",
        "How long audit entries and finished operations are kept."),
    "concurrency_limit": Setting(
        10, 1, 50, "Concurrency limit", "devices",
        "Devices updated in parallel. Higher values finish bulk work sooner "
        "and load the network more."),
    "feed_warning_threshold": Setting(
        500, 1, 1_000_000, "Feed size warning", "IP addresses",
        "A feed refresh with more addresses than this shows a warning and is audited."),
}

_WHOLE_NUMBER = re.compile(r"[+-]?[0-9]+")


def clamp(name: str, value) -> int:
    """Return the stored *value* of a setting, limited to its range.

    A missing or non-numeric value gives the default.
    """
    setting = SETTINGS[name]
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return setting.default
    return min(max(number, setting.minimum), setting.maximum)


def read_setting(conn, name: str) -> int:
    """Read one setting through the open connection *conn*."""
    if name not in SETTINGS:  # also keeps arbitrary text out of the SQL
        raise KeyError(name)
    row = conn.execute(f"SELECT {name} FROM app_settings WHERE id = 1").fetchone()
    return clamp(name, row[0] if row else None)


def animations_enabled(db_path: str) -> bool:
    """Whether the Web UI animates. Off by default, and when it cannot be read."""
    try:
        with get_db(db_path) as conn:
            row = conn.execute("SELECT animations_enabled FROM app_settings WHERE id = 1").fetchone()
        return bool(row and row[0])
    except Exception:
        logger.exception("Could not read the animation setting")
        return False


def validate_settings(data, *, from_form: bool = False):
    """Validate a whole submission and return ``(values, errors)``.

    Keys of *data* that are not settings are ignored. If any setting is invalid,
    ``values`` is empty, so nothing from the submission gets saved.

    With ``from_form`` the values are text and a blank field means "leave
    unchanged". Otherwise (JSON) each value must be an integer.
    """
    values, errors = {}, []
    for name, setting in SETTINGS.items():
        if name not in data:
            continue
        value = data[name]
        if from_form and isinstance(value, str):
            value = value.strip()
            if not value:
                continue
            value = _parse(value)
        # type() rather than isinstance(): bool is a subclass of int
        if type(value) is int and setting.minimum <= value <= setting.maximum:
            values[name] = value
        else:
            errors.append(
                f"{name} must be a whole number from "
                f"{setting.minimum} to {setting.maximum}"
            )
    return ({} if errors else values), errors


def _parse(text: str):
    """Return *text* as an int, or None if it is not a whole number."""
    if not _WHOLE_NUMBER.fullmatch(text):
        return None
    try:
        return int(text)
    except ValueError:  # more digits than Python will convert
        return None

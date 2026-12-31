"""Unit tests for DeviceError and BaseDeviceClient.probe."""

import pytest

from clients.base_client import BaseDeviceClient, ProbeResult
from clients.errors import KINDS, DeviceError


class StubClient(BaseDeviceClient):
    def __init__(self, health):
        self.health = health

    def add_rules_bulk(self, ip_addresses):
        return {"success": [], "failed": [], "skipped": []}

    remove_rules_bulk = add_rules_bulk

    def check_health(self):
        if isinstance(self.health, Exception):
            raise self.health
        return self.health


@pytest.mark.parametrize("kind", KINDS)
def test_device_error_keeps_kind_and_has_empty_lists(kind):
    error = DeviceError(kind)
    assert (error.kind, str(error)) == (kind, kind)
    assert error.success == error.skipped == error.failed == []


def test_device_error_copies_confirmed_ips():
    done = ["192.0.2.1/32"]
    error = DeviceError("timeout", "commit timed out", success=done,
                        skipped=["192.0.2.2/32"], failed=["192.0.2.3/32"])
    done.append("192.0.2.9/32")
    assert error.success == ["192.0.2.1/32"]
    assert error.skipped == ["192.0.2.2/32"]
    assert error.failed == ["192.0.2.3/32"]


def test_device_error_rejects_unknown_kind():
    with pytest.raises(ValueError):
        DeviceError("offline")


def test_probe_healthy():
    assert StubClient(True).probe() == ProbeResult(True, None, "")


def test_probe_false_health_is_unreachable():
    result = StubClient(False).probe()
    assert (result.reachable, result.kind) == (False, "unreachable")


@pytest.mark.parametrize("kind", KINDS)
def test_probe_reports_device_error_kind(kind):
    result = StubClient(DeviceError(kind, "why")).probe()
    assert result == ProbeResult(kind != "unreachable", kind, "why")


def test_probe_leaves_unexpected_exception_text_out_of_message():
    result = StubClient(RuntimeError("https://host/?key=placeholder")).probe()
    assert (result.reachable, result.kind) == (False, "unreachable")
    assert result.message == "health check failed: RuntimeError"

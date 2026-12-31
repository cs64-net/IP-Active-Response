"""Block sending for CLI clients (clients/cli_batch.py)."""

import pytest

from clients import cli_batch
from clients.cli_batch import run_block
from clients.errors import DeviceError
from tests.fake_shell import FakeShell

LINES = ["deny ip host 10.0.0.1 any", "bad line", "deny ip host 10.0.0.2 any"]
ERROR = "        ^\n% Invalid input detected at '^' marker."


def _reply(line):
    return ERROR if line == "bad line" else ""


@pytest.mark.parametrize("prompt", [
    "Router(config-ext-nacl)#", "ciscoasa/act(config)# ", "user@srx# ",
    "admin@PA-220> ", "FGT-1 (SOC_GRP) # ",
])
def test_replies_are_split_per_line(prompt):
    shell = FakeShell(_reply, prompt=prompt)
    shell.feed(f"stale\r\n{prompt}")

    assert run_block(shell, LINES, 1) == ["", ERROR, ""]
    assert shell.sent[:-1] == LINES
    assert "ar-end-" in shell.sent[-1]


def test_no_lines_sends_nothing():
    shell = FakeShell()

    assert run_block(shell, [], 1) == []
    assert shell.sent == []


def test_missing_marker_raises_timeout(monkeypatch):
    monkeypatch.setattr(cli_batch, "PER_LINE_TIMEOUT", 0)
    shell = FakeShell(lambda line: None if line == "bad line" else "")

    with pytest.raises(DeviceError) as raised:
        run_block(shell, LINES, 0.1)
    assert raised.value.kind == "timeout"


def test_timeout_grows_with_the_line_count(monkeypatch):
    limits = []
    monkeypatch.setattr(cli_batch, "_read_to_marker",
                        lambda channel, marker, limit: limits.append(limit) or "")

    for count in (1, 500):
        with pytest.raises(DeviceError):
            run_block(FakeShell(), ["x"] * count, 10)
    assert limits == [pytest.approx(10.2), pytest.approx(110)]


def test_closed_connection_is_unreachable():
    shell = FakeShell(lambda line: None)
    shell.closed = True

    with pytest.raises(DeviceError) as raised:
        run_block(shell, LINES, 1)
    assert raised.value.kind == "unreachable"


def test_unmatched_replies_are_not_guessed():
    # A reply line that looks like a prompt would shift the later replies
    shell = FakeShell(lambda line: "peer#1" if line == "bad line" else "")

    with pytest.raises(DeviceError) as raised:
        run_block(shell, LINES, 1)
    assert raised.value.kind == "rejected"

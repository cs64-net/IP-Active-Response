"""Block sending and error detection shared by the Cisco IOS and ASA clients."""

import re

from clients.cli_batch import run_block
from clients.errors import DeviceError

# IOS errors start with "%", ASA errors with "ERROR:"
_ERROR = re.compile(r"^\s*(?:%|ERROR:)", re.M)
_NOTICE = re.compile(r"^\s*(?:WARNING|INFO):.*$", re.M)
_NOT_FOUND = re.compile(r"does not exist|not found", re.I)


def change_entries(shell, header: str, entries: list, present: str,
                   results: dict, timeout: float) -> None:
    """Send one chunk of list entries and record the outcome of each IP.

    A configuration command prints nothing when it is accepted, so any reply
    other than a warning is a failure, unless it matches *present*.

    Args:
        shell: Channel in privileged EXEC mode with paging off.
        header: Command that enters the list's configuration mode.
        entries: ``(ip, command)`` pairs.
        present: Pattern of the reply saying the list is already as requested.
        results: Dict whose 'success' and 'failed' lists are appended to.
        timeout: Seconds to wait for the chunk, see ``run_block``.
    """
    replies = run_block(
        shell,
        ["configure terminal", header, *(c for _, c in entries), "end"],
        timeout)
    # If the list was not opened, no entry reached it
    refused = replies[0] if _ERROR.search(replies[0]) else _said(replies[1])

    for (ip, _), reply in zip(entries, replies[2:-1]):
        error = refused or _said(reply)
        if error and (refused or not re.search(present, error, re.I)):
            results["failed"].append({"ip": ip, "error": error})
        else:
            results["success"].append(ip)


def configure(shell, commands: list, timeout: float) -> None:
    """Run *commands* in configuration mode.

    Raises:
        DeviceError: ``rejected`` if a command returns an error other than
            "not found".
    """
    for reply in run_block(
            shell, ["configure terminal", *commands, "end"], timeout):
        _check(reply)


def show(shell, command: str, timeout: float) -> str:
    """Return the output of a show command.

    Raises:
        DeviceError: ``rejected`` if the device returns an error other than
            "not found".
    """
    reply = run_block(shell, [command], timeout)[0]
    _check(reply)
    return reply


def _said(reply: str) -> str:
    """*reply* without warnings and notices."""
    return _NOTICE.sub("", reply).strip()


def _check(reply: str) -> None:
    if _ERROR.search(reply) and not _NOT_FOUND.search(reply):
        raise DeviceError("rejected", _said(reply))

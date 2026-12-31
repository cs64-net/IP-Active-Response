"""Send a block of CLI lines to a network device and split the replies."""

import codecs
import re
import time
import uuid

from clients.errors import DeviceError

# Seconds added to the timeout for each line in the block
PER_LINE_TIMEOUT = 0.2

# A prompt at the start of a line: "Router(config)#", "user@host> ",
# "ciscoasa/act# ", "FGT-1 (grp) # ". Error replies start with "%" or a space
# and do not match.
PROMPT = re.compile(r"^\w[\w.@:~/-]*(?: ?\([^()\n]*\))* ?[#>] ?", re.M)

_CONTROL = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\r\x00\x07]")


def run_block(channel, lines: list, timeout: float) -> list:
    """Send *lines* at once and return the reply to each line, in order.

    The block is followed by a comment line holding a unique end marker. The
    reply is complete when a prompt follows that marker. Paging must be off,
    and each line must produce exactly one prompt.

    Args:
        channel: Paramiko shell channel that is waiting at a prompt.
        lines: Commands without newlines.
        timeout: Seconds to wait, before the allowance per line is added.

    Returns:
        One string per line, without the echoed command or the prompt. The
        caller decides which replies are errors.

    Raises:
        DeviceError: ``timeout`` if the end marker is not seen, ``unreachable``
            if the connection closes, ``rejected`` if the replies cannot be
            matched to the lines.
    """
    if not lines:
        return []

    marker = f"ar-end-{uuid.uuid4().hex}"
    limit = timeout + len(lines) * PER_LINE_TIMEOUT

    while channel.recv_ready():  # leftovers would shift every reply by one
        if not channel.recv(65535):
            break

    try:
        channel.sendall("".join(f"{line}\n" for line in [*lines, f"! {marker}"]))
        text = _read_to_marker(channel, marker, limit)
    except TimeoutError as e:  # socket.timeout from a blocked send or recv
        raise DeviceError(
            "timeout", f"No reply to {len(lines)} commands: {e}") from e
    except (OSError, EOFError) as e:
        raise DeviceError("unreachable", f"Connection lost: {e}") from e

    # One part per line, then the marker line, then what follows its prompt
    parts = PROMPT.split(text)
    if len(parts) != len(lines) + 2 or marker not in parts[-2]:
        raise DeviceError(
            "rejected",
            f"Could not match the device replies to {len(lines)} commands")
    return [part.partition("\n")[2].strip("\n") for part in parts[:-2]]


def _read_to_marker(channel, marker: str, limit: float) -> str:
    """Read until a prompt follows *marker*, for at most *limit* seconds."""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    raw = ""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if channel.recv_ready():
            data = channel.recv(65535)
            if not data:
                raise EOFError("connection closed by the device")
            raw += decoder.decode(data)
            # Only a chunk ending like a prompt can complete the reply
            if raw.rstrip().endswith(("#", ">")):
                text = _CONTROL.sub("", raw)
                at = text.find(marker)
                if at >= 0 and any(not text[m.end():].strip()
                                   for m in PROMPT.finditer(text, at)):
                    return text
        elif channel.closed:
            raise EOFError("connection closed by the device")
        else:
            time.sleep(0.05)
    raise DeviceError("timeout", f"No end of reply within {limit:.0f} s")

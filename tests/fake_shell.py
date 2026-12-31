"""A fake Paramiko shell channel that echoes commands like a network CLI."""


class FakeShell:
    """Echo each sent line, then its reply, then the prompt.

    Args:
        reply: Called with each line; returns the device's output for it, or
            None to stop answering (a hung command).
        prompt: The CLI prompt.
        chunk: Bytes returned per ``recv``.
    """

    def __init__(self, reply=lambda line: "", prompt="Router(config)#", chunk=7):
        self.reply = reply
        self.prompt = prompt
        self.chunk = chunk
        self.sent = []
        self.closed = False
        self.hung = False
        self._buffer = b""

    def sendall(self, data: str) -> None:
        for line in data.splitlines():
            self.sent.append(line)
            if self.hung:
                continue
            output = self.reply(line)
            if output is None:
                self.hung = True
                self.feed(f"{line}\r\n")
                continue
            if output:
                output = output.replace("\n", "\r\n") + "\r\n"
            self.feed(f"{line}\r\n{output}{self.prompt}")

    def feed(self, text: str) -> None:
        self._buffer += text.encode("utf-8")

    def recv_ready(self) -> bool:
        return bool(self._buffer)

    def recv(self, size: int) -> bytes:
        size = min(size, self.chunk)
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        return data

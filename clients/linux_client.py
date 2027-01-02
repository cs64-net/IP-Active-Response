"""Linux device client for managing IP blocks via SSH.

Uses paramiko to execute null route commands on remote Linux hosts.
"""

import io
import ipaddress
import logging
import re
import shlex
from collections import Counter
from typing import NamedTuple, Optional

import paramiko

from clients.errors import DeviceError
from clients.net_security import apply_host_key_policy
from clients.ssh_errors import bulk_error, device_error, probe_session
from clients.base_client import ProbeResult
from clients.null_routes import (
    ADD, CONFLICT, Route, RouteTable, classify_add, classify_remove, parse_destination,
)

logger = logging.getLogger(__name__)

BATCH_SIZE = 200
EXEC_TIMEOUT = 60

# Route protocol that marks a blackhole route as added by this application
ROUTE_PROTO = "201"

# Spare metrics for the stand-in route used while a limited `ip` tags a route
STANDIN_METRICS = (4000000000, 4000000001)

ROUTE_TYPES = frozenset((
    "unicast", "local", "broadcast", "anycast", "multicast",
    "blackhole", "unreachable", "prohibit", "throw", "nat",
))

# Documentation prefixes, used to test whether a limited `ip` honours `proto`
TEST_PREFIXES = {
    4: ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"),
    6: ("2001:db8::/32", "3fff::/20"),
}

RT_PROTOS_CMD = (
    "bash -c 'for d in /etc/iproute2 /usr/share/iproute2 /usr/lib/iproute2; do "
    'for f in "$d"/rt_protos "$d"/rt_protos.d/*.conf; do '
    '[ -f "$f" ] && cat "$f" && echo; done; done; true\''
)


class _Line(NamedTuple):
    """One parsed line of `ip route show` output."""

    type: str
    network: object
    proto: Optional[str]
    metric: Optional[str]
    text: str


def _ip(version: int) -> str:
    return "ip -6" if version == 6 else "ip"


def _parse_routes(output: str, version: int) -> list:
    """Parse `ip route show` output. Raises DeviceError on any unknown line."""
    routes = []
    for raw in output.splitlines():
        tokens = raw.split()
        if not tokens:
            continue
        if raw[0].isspace() or tokens[0] == "nexthop":
            continue  # next hop of the previous route
        kind = "unicast"
        if tokens[0] in ROUTE_TYPES:
            kind = tokens.pop(0)
        try:
            dest = tokens[0]
            if dest == "default":
                dest = "::/0" if version == 6 else "0.0.0.0/0"
            network = parse_destination(dest)
            if network.version != version:
                raise ValueError("wrong address family")
        except (IndexError, ValueError):
            raise DeviceError("rejected", f"Unable to parse route line: {raw.strip()[:200]!r}")
        fields = dict(zip(tokens[1:], tokens[2:]))
        routes.append(_Line(kind, network, fields.get("proto"), fields.get("metric"),
                            " ".join(raw.split())))
    return routes


def _rejects_proto(error: str) -> bool:
    error = error.lower()
    return (("proto" in error or '"201"' in error or "'201'" in error)
            and any(w in error for w in ("invalid", "wrong", "unknown", "unrecognized", "garbage", "expected")))


_warned = set()  # (host, output) already reported as unrecognized


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return False
    return True


def _parse_gateways(output: str):
    """Gateway addresses in ``ip route show default`` output.

    Returns None if a line is not recognized. A default route without ``via``
    (a tunnel or point-to-point link) has no gateway.
    """
    gateways = []
    for line in output.splitlines():
        words = line.split()
        if not words:
            continue
        if words[0] not in ("default", "nexthop"):
            return None
        if "via" in words:
            rest = words[words.index("via") + 1:]
            if rest[:1] in (["inet"], ["inet6"]):
                rest = rest[1:]
            if not rest or not _is_address(rest[0]):
                return None
            gateways.append(rest[0])
    return gateways


class LinuxClientError(Exception):
    """Custom exception for Linux client operations."""
    pass


class LinuxClient:
    """Client for managing IP blocks on Linux devices via SSH."""

    # Set by clients.net_security.apply_security
    verify_tls = False
    verify_identity = False
    legacy_ssh = False

    # Set by the first route call: True when `ip` cannot show route protocols
    limited = None

    def __init__(self, host: str, port: int, username: str,
                 password: str = None, key_path: str = None,
                 key_content: str = None, sudo_password: str = None):
        """Initialize SSH connection parameters.

        Args:
            host: Hostname or IP of the Linux device.
            port: SSH port number.
            username: SSH username.
            password: SSH password (optional if key_path/key_content provided).
            key_path: Path to SSH private key file (optional).
            key_content: SSH private key content as string (optional).
            sudo_password: Password for sudo commands (optional, defaults to ssh password).
        """
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.key_path = key_path
        self.key_content = key_content
        self.sudo_password = sudo_password or password

    def _get_ssh_client(self) -> paramiko.SSHClient:
        """Create and connect an SSH client.

        Returns:
            Connected paramiko.SSHClient instance.

        Raises:
            LinuxClientError: If connection fails.
        """
        client = paramiko.SSHClient()
        apply_host_key_policy(client, self.verify_identity, self.legacy_ssh)
        connect_kwargs = {
            "hostname": self.host,
            "port": self.port,
            "username": self.username,
            "timeout": 10,
        }
        if self.key_content:
            # Try RSA, then Ed25519, then ECDSA
            pkey = None
            key_file = io.StringIO(self.key_content)
            for key_class in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey):
                try:
                    key_file.seek(0)
                    pkey = key_class.from_private_key(key_file)
                    break
                except Exception:
                    continue
            if pkey is None:
                raise LinuxClientError("Unable to parse SSH key content as RSA, Ed25519, or ECDSA.")
            connect_kwargs["pkey"] = pkey
        elif self.key_path:
            connect_kwargs["key_filename"] = self.key_path
        elif self.password:
            connect_kwargs["password"] = self.password
        client.connect(**connect_kwargs)
        return client

    def _connect(self) -> paramiko.SSHClient:
        """``_get_ssh_client`` with failures reported as ``DeviceError``."""
        try:
            return self._get_ssh_client()
        except LinuxClientError as e:  # unusable key
            raise DeviceError("config", str(e)) from e
        except Exception as e:
            raise device_error(e, f"SSH connection to {self.host}:{self.port} failed",
                               connecting=True) from e

    def _run_cmd(self, client: paramiko.SSHClient, cmd: str) -> tuple:
        """Run a command via SSH, using sudo if available.

        Tries the command with sudo first (piping the sudo password via stdin).
        If sudo_password is not set, runs without sudo.

        Args:
            client: Connected SSHClient.
            cmd: The command to execute.

        Returns:
            Tuple of (exit_status, stdout_text, stderr_text).
        """
        if self.sudo_password and self.username != "root":
            full_cmd = f"sudo -S {cmd}"
            stdin, stdout, stderr = client.exec_command(full_cmd, timeout=EXEC_TIMEOUT)
            stdin.write(self.sudo_password + "\n")
            stdin.flush()
        else:
            stdin, stdout, stderr = client.exec_command(cmd, timeout=EXEC_TIMEOUT)

        # Drain before waiting: a large route table would otherwise stall the channel
        out_text = stdout.read().decode().strip()
        err_text = stderr.read().decode().strip()
        # recv_exit_status() alone would wait forever
        if not stdout.channel.status_event.wait(EXEC_TIMEOUT):
            raise DeviceError("timeout", f"No exit status from {self.host} "
                                         f"after {EXEC_TIMEOUT} seconds")
        exit_status = stdout.channel.recv_exit_status()
        if exit_status == -1:
            raise EOFError("connection closed before the command finished")
        # Filter out the sudo password prompt from stderr
        # "[sudo] password for x:", or "[sudo: authenticate] Password:" (sudo-rs).
        # The prompt has no newline, so a real error can follow it on the line.
        err_text = re.sub(r"\[sudo[^\]\n]*\][^:\n]*:[ \t]*", "", err_text).strip()
        return exit_status, out_text, err_text

    @staticmethod
    def _is_ipv6(ip_str: str) -> bool:
        """Check if an IP address string is IPv6.

        Args:
            ip_str: IP address, optionally with CIDR suffix.

        Returns:
            True if the address is IPv6.
        """
        return ":" in ip_str.split("/")[0]

    def _build_batch_cmd(self, ips: list, action: str, counts: dict = None) -> str:
        """Build a single shell command string for a batch of route operations.

        Commands are joined with ` ; ` inside a `bash -c` wrapper so that
        sudo applies to the entire batch and one failure doesn't abort the rest.
        Each step prints `OK <ip>` or `ERR <ip> <message>`.

        Args:
            ips: List of IP address strings.
            action: Either "add" or "del". Both act only with ROUTE_PROTO.
            counts: For "del", the number of owned routes per IP (default 1).

        Returns:
            A bash -c wrapped command string.
        """
        cmds = []
        for ip in ips:
            target = shlex.quote(ip)
            prefix = _ip(6 if self._is_ipv6(ip) else 4)
            step = f"{prefix} route {action} blackhole {target} proto {ROUTE_PROTO}"
            step = " && ".join([step] * (counts or {}).get(ip, 1))
            cmds.append(self._step(step, target))
        return self._wrap(cmds)

    @staticmethod
    def _step(commands: str, target: str) -> str:
        return (f"e=$({{ {commands}; }} 2>&1) && echo OK {target} || "
                f"echo ERR {target} \"${{e//$'\\n'/ }}\"")

    @staticmethod
    def _wrap(steps: list) -> str:
        return f"bash -c {shlex.quote(' ; '.join(steps))}"

    def _run_batch(self, client, command: str) -> tuple:
        """Run a batch command. Returns (set of confirmed, {ip: error}, stderr)."""
        _, out_text, err_text = self._run_cmd(client, command)
        done, errors = set(), {}
        for line in out_text.splitlines():
            word, _, rest = line.strip().partition(" ")
            if word == "OK":
                done.add(rest.strip())
            elif word == "ERR":
                ip, _, message = rest.partition(" ")
                errors[ip] = message.strip()[-300:]
        return done, errors, err_text.strip()[-300:]

    def _checked(self, client, cmd: str) -> str:
        """Run a read command; any failure raises DeviceError."""
        try:
            status, out_text, err_text = self._run_cmd(client, cmd)
        except Exception as e:
            raise device_error(e, f"'{cmd}' failed on {self.host}") from e
        if status != 0:
            raise DeviceError("rejected",
                              f"'{cmd}' failed on {self.host}: {err_text[-300:]}")
        return out_text

    def default_gateway(self) -> list:
        """Addresses of the IPv4 and IPv6 default gateways (``ip route``).

        Raises:
            DeviceError: the connection or the login failed.
        """
        client = self._connect()
        try:
            gateways = []
            for command in ("ip route show default", "ip -6 route show default"):
                try:
                    output = self._checked(client, command)
                except DeviceError as e:
                    if e.kind != "rejected":
                        raise
                    continue  # for example, IPv6 is disabled
                found = _parse_gateways(output)
                if found is None:
                    self._warn_unrecognized(command)
                else:
                    gateways += found
            return gateways
        finally:
            client.close()

    def source_addresses(self) -> list:
        """The application's source address as this device sees it.

        Run without sudo, which would drop ``SSH_CONNECTION``.

        Raises:
            DeviceError: the connection or the command failed.
        """
        client = self._connect()
        try:
            _, stdout, _ = client.exec_command('echo "$SSH_CONNECTION"',
                                               timeout=EXEC_TIMEOUT)
            fields = stdout.read().decode(errors="replace").split()
        except Exception as e:
            raise device_error(e, f"Reading the source address failed on {self.host}") from e
        finally:
            client.close()
        # "client_ip client_port server_ip server_port"
        if len(fields) == 4 and _is_address(fields[0]):
            return fields[:1]
        self._warn_unrecognized("SSH_CONNECTION")
        return []

    def _warn_unrecognized(self, what: str) -> None:
        """Warn once per device about output a parser does not recognize."""
        if (self.host, what) not in _warned:
            _warned.add((self.host, what))
            logger.warning("Unrecognized output of %s on %s; that address is "
                           "not protected", what, self.host)

    def _is_limited(self, client) -> bool:
        """True when `ip` is not iproute2 (BusyBox cannot list by protocol)."""
        try:
            _, out_text, err_text = self._run_cmd(client, "ip -V")
        except Exception as e:
            raise device_error(e, f"'ip -V' failed on {self.host}") from e
        self.limited = "iproute2" not in f"{out_text}\n{err_text}"
        return self.limited

    def _read_table(self, client, limited: bool) -> RouteTable:
        """Read the main table of both families and mark the owned routes.

        iproute2 leaves out `proto` when filtering by it and may print a name
        otherwise, so ownership comes from the filtered listing. A limited `ip`
        cannot tell, so every route there counts as not owned.
        """
        routes = []
        for version in (4, 6):
            show = f"{_ip(version)} route show table main"
            lines = _parse_routes(self._checked(client, show), version)
            owned = Counter()
            if not limited:
                filtered = self._checked(client, f"{show} proto {ROUTE_PROTO}")
                owned = Counter((r.type, r.network, r.metric)
                                for r in _parse_routes(filtered, version)
                                if r.type == "blackhole")
            # Match lines that show a protocol first: an untagged twin has none
            for line in sorted(lines, key=lambda r: r.proto in (None, "boot")):
                key = (line.type, line.network, line.metric)
                mine = owned[key] > 0
                if mine:
                    owned[key] -= 1
                routes.append(Route(line.network, line.type == "blackhole", mine,
                                    line.text, ref=line))
        return RouteTable(routes)

    def _prepare_change(self, client, limited: bool, table: RouteTable, versions: set) -> set:
        """Confirm that ROUTE_PROTO can be used before anything is changed.

        Returns:
            Address families (4, 6) on which the protocol is ignored on delete.

        Raises:
            DeviceError: ``config`` if something else uses the protocol, or
                `ip` does not accept it.
        """
        for line in self._checked(client, RT_PROTOS_CMD).splitlines():
            tokens = line.split("#")[0].split()
            try:
                number = int(tokens[0], 0) if tokens else None
            except ValueError:
                continue
            if number == int(ROUTE_PROTO):
                raise DeviceError(
                    "config", f"Route protocol {ROUTE_PROTO} is already named in rt_protos "
                              f"on {self.host}; no routes were changed")

        if not limited:
            for version in (4, 6):
                out = self._checked(
                    client, f"{_ip(version)} route show table all proto {ROUTE_PROTO}")
                for line in out.splitlines():
                    if line.strip() and not line[0].isspace() \
                            and line.split()[0] not in ("blackhole", "nexthop"):
                        raise DeviceError(
                            "config",
                            f"Route protocol {ROUTE_PROTO} is used by another route on "
                            f"{self.host} ({line.strip()[:200]}); no routes were changed")
            return set()

        return {v for v in sorted(versions) if self._ignores_proto(client, v, table)}

    def _ignores_proto(self, client, version: int, table: RouteTable) -> bool:
        """Self-test for a limited `ip`: does delete honour the protocol?"""
        prefix = next((p for p in TEST_PREFIXES[version]
                       if not table.overlaps(parse_destination(p))), None)
        if prefix is None:
            raise DeviceError("config", f"No unused documentation prefix on {self.host} "
                                        "to test route protocol support")
        route = f"{_ip(version)} route {{}} blackhole {prefix} proto {{}}"
        status, _, error = self._run_cmd(client, route.format("add", "static"))
        if status != 0:
            kind = "config" if _rejects_proto(error) else "rejected"
            raise DeviceError(kind, f"Route protocol test failed on {self.host}: {error[-300:]}")
        deleted = False
        try:
            deleted = self._run_cmd(client, route.format("del", ROUTE_PROTO))[0] == 0
        finally:
            if not deleted:
                self._checked(client, route.format("del", "static"))
        return deleted

    def _conflict_error(self, message: str) -> str:
        return f"Conflicting route on {self.host}: {message}"

    def _change_routes(self, ip_addresses: list, action: str) -> dict:
        """Classify and apply an add or remove for a list of IPs in one session.

        Returns:
            Dict with 'success', 'skipped', 'failed' ({ip, error}) and, when a
            manual route blocks an IP, 'notes' ({ip: route text}).

        Raises:
            DeviceError: If the route table cannot be read or parsed, or the
                route protocol cannot be used safely.
        """
        results = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results

        wanted = {}  # network -> requested spellings
        for ip in ip_addresses:
            try:
                wanted.setdefault(parse_destination(ip), []).append(ip)
            except ValueError:
                results["failed"].append({"ip": ip, "error": "Not an IP address or range"})

        def report(network, outcome, note=None, error=None):
            for ip in wanted[network]:
                if outcome == "failed":
                    results["failed"].append({"ip": ip, "error": error})
                else:
                    results[outcome].append(ip)
                if note is not None:
                    results.setdefault("notes", {})[ip] = note.text

        try:
            client = self._connect()
        except DeviceError as e:
            e.failed = list(results["failed"])
            raise

        try:
            self._apply(client, wanted, action, report)
        except DeviceError as e:
            e.success = e.success or list(results["success"])
            e.skipped = e.skipped or list(results["skipped"])
            e.failed = results["failed"] + e.failed
            raise
        except Exception as e:
            # Batches confirmed before the connection dropped are still done
            raise bulk_error(e, f"Route {action} failed on {self.host}", results) from e
        finally:
            client.close()

        logger.info("Bulk %s on %s: %d changed, %d skipped, %d failed", action, self.host,
                    len(results["success"]), len(results["skipped"]), len(results["failed"]))
        return results

    def _apply(self, client, wanted: dict, action: str, report) -> None:
        limited = self._is_limited(client)
        table = self._read_table(client, limited)

        # command destination -> (network, note, number of deletes). On a limited
        # `ip` the number is an upper bound and the note is decided afterwards.
        todo = {}
        for network in wanted:
            if action == "add":
                decision = classify_add(network, table)
                if decision.action == ADD:
                    todo[str(network)] = (network, None, 1)
                elif decision.action == CONFLICT:
                    report(network, "failed",
                           error=self._conflict_error(decision.route.text))
                else:
                    report(network, "skipped", decision.route)
                continue

            decision = classify_remove(network, table)
            if limited:
                # Ownership is unreadable: let `del ... proto` decide
                exact = [r for r in table.at(network) if r.null]
                if exact:
                    todo[str(network)] = (network, None, len(exact))
                else:
                    covering = table.covering(network)
                    report(network, "skipped", covering[0] if covering else None)
            elif decision.owned:
                todo[str(network)] = (network, decision.note, len(decision.owned))
            else:
                report(network, "skipped", decision.note)

        if not todo:
            return

        versions = {network.version for network, _, _ in todo.values()}
        ignored = self._prepare_change(client, limited, table, versions)
        refused = []
        if action == "remove":
            for dest in [d for d, (n, _, _) in todo.items() if n.version in ignored]:
                refused.extend(wanted[todo.pop(dest)[0]])

        verb = "add" if action == "add" else "del"
        counts = {dest: count for dest, (_, _, count) in todo.items()}
        destinations = list(todo)
        unconfirmed = {}  # destination -> error, to be judged against a fresh read
        # A limited `ip` cannot count the owned routes, and one delete takes only
        # one metric: repeat until none matches, at most once per blackhole read
        repeat = limited and action == "remove"
        deleted = Counter()

        def left(network, dest):
            """A blackhole that still covers after the deletes on a limited `ip`."""
            covering = table.covering(network)
            return covering[deleted[dest]] if len(covering) > deleted[dest] else None

        while destinations:
            again = []
            for i in range(0, len(destinations), BATCH_SIZE):
                batch = destinations[i:i + BATCH_SIZE]
                done, errors, stderr = self._run_batch(
                    client, self._build_batch_cmd(batch, verb, None if repeat else counts))
                for dest in batch:
                    network, note, count = todo[dest]
                    if dest in done:
                        if repeat:
                            deleted[dest] += 1
                            if deleted[dest] < count:
                                again.append(dest)
                                continue
                            note = left(network, dest)
                        report(network, "success", note)
                        continue
                    error = errors.get(dest) or stderr or "Command did not confirm"
                    if action == "add" and _rejects_proto(error):
                        raise DeviceError("config", f"`ip` on {self.host} rejects proto: {error}")
                    if action == "add" and "File exists" in error:
                        unconfirmed[dest] = error
                    elif action == "remove" and not limited and dest in errors:
                        unconfirmed[dest] = error
                    elif action == "remove" and "No such process" in error:
                        report(network, "success" if deleted[dest] else "skipped",
                               left(network, dest))
                    else:
                        report(network, "failed", error=error)
            destinations = again

        if unconfirmed:
            table = self._read_table(client, limited)
            for dest, error in unconfirmed.items():
                network = todo[dest][0]
                if action == "add":
                    decision = classify_add(network, table)
                    if decision.action == CONFLICT:
                        report(network, "failed",
                               error=self._conflict_error(decision.route.text))
                    elif decision.action == ADD:
                        report(network, "failed", error=error)
                    else:
                        report(network, "skipped", decision.route)
                else:
                    decision = classify_remove(network, table)
                    if decision.owned:
                        report(network, "failed", error=error)
                    else:
                        report(network, "skipped", decision.note)

        if refused:
            raise DeviceError(
                "config",
                f"`ip` on {self.host} ignores the route protocol on delete, so routes "
                "cannot be removed safely",
                failed=[{"ip": ip, "error": "Route protocol is ignored by this device"}
                        for ip in refused])

    def tag_routes(self, ip_addresses: list) -> dict:
        """Tag untagged blackhole routes left by the previous version.

        Only a blackhole route with no protocol and exactly a given destination
        is changed. This is the one use of `ip route replace`. A limited `ip`
        leaves a destination with more than one route untagged, with a warning:
        its delete could take the wrong one.

        Args:
            ip_addresses: IPs recorded as applied to this device.

        Returns:
            Dict with 'success' (tagged), 'skipped' (left as they are) and an
            empty 'failed'. It returns only once a read confirms every IP.

        Raises:
            DeviceError: If any IP could not be confirmed.
        """
        results = {"success": [], "failed": [], "skipped": []}
        if not ip_addresses:
            return results
        try:
            client = self._connect()
            try:
                self._tag(client, ip_addresses, results)
            finally:
                client.close()
        except Exception as e:
            raise device_error(e, f"Tagging routes failed on {self.host}") from e
        logger.info("Tagged %d existing routes on %s", len(results["success"]), self.host)
        return results

    def _tag(self, client, ip_addresses: list, results: dict) -> None:
        limited = self._is_limited(client)
        table = self._read_table(client, limited)

        todo = {}  # destination -> (network, metrics, requested spellings)
        for ip in ip_addresses:
            try:
                network = parse_destination(ip)
            except ValueError:
                results["skipped"].append(ip)
                continue
            routes = table.at(network)
            metrics = [
                r.ref.metric for r in routes
                if r.null and not r.owned and r.ref.proto in (None, "boot")
                # `replace` could overwrite another route with the same metric
                and (limited or sum(o.ref.metric == r.ref.metric for o in routes) == 1)
            ]
            if metrics and limited and len(routes) > 1:
                logger.warning("Left %s on %s untagged: the destination has more than "
                               "one route", ip, self.host)
                results["skipped"].append(ip)
            elif metrics:
                todo.setdefault(str(network), (network, metrics, []))[2].append(ip)
            else:
                results["skipped"].append(ip)
        if not todo:
            return

        versions = {network.version for network, _, _ in todo.values()}
        if self._prepare_change(client, limited, table, versions):
            # Tagging on a limited `ip` deletes by protocol, which is not safe here
            raise DeviceError(
                "config",
                f"`ip` on {self.host} ignores the route protocol on delete, so existing "
                "routes cannot be tagged safely")

        steps = []
        for dest, (network, metrics, _) in todo.items():
            target = shlex.quote(dest)
            route = f"{_ip(network.version)} route {{}} blackhole {target}"
            commands = []
            for metric in metrics:
                suffix = f" metric {int(metric)}" if metric is not None else ""
                tagged = f"{route} proto {ROUTE_PROTO}{suffix}"
                if limited:
                    # `replace` cannot be limited to untagged routes here. A tagged
                    # stand-in keeps the destination blocked, and stays if both the
                    # tagged add and the restore fail.
                    spare = next(m for m in STANDIN_METRICS if str(m) != metric)
                    standin = f"{route} proto {ROUTE_PROTO} metric {spare}"
                    drop = standin.format("del")
                    commands.append(
                        f"{standin.format('add')} && "
                        f"{{ {route.format('del')} proto boot{suffix} || {{ {drop}; false; }}; }} && "
                        f"{{ {tagged.format('add')} || "
                        f"{{ {route.format('add')} proto boot{suffix} && {drop}; false; }}; }} && "
                        f"{drop}")
                else:
                    commands.append(tagged.format("replace"))
            steps.append(self._step(" && ".join(commands), target))

        done, errors, stderr = set(), {}, ""
        for i in range(0, len(steps), BATCH_SIZE):
            batch_done, batch_errors, stderr = self._run_batch(
                client, self._wrap(steps[i:i + BATCH_SIZE]))
            done |= batch_done
            errors.update(batch_errors)

        table = self._read_table(client, limited)
        failed = []
        for dest, (network, _, spellings) in todo.items():
            routes = [r for r in table.at(network) if r.null]
            if limited:
                # A delete that finds no `boot` route means it has another protocol
                if "No such process" in errors.get(dest, "") and routes:
                    results["skipped"].extend(spellings)
                    continue
                confirmed = dest in done and bool(routes)
            else:
                confirmed = any(r.owned for r in routes) and not any(
                    not r.owned and r.ref.proto in (None, "boot") for r in routes)
            if confirmed:
                results["success"].extend(spellings)
            else:
                error = errors.get(dest) or stderr or "Tag was not confirmed"
                failed.extend({"ip": ip, "error": error} for ip in spellings)
        if failed:
            raise DeviceError(
                "rejected",
                f"Could not tag {len(failed)} route(s) on {self.host}: {failed[0]['error']}",
                success=results["success"], skipped=results["skipped"], failed=failed)

    def add_null_route(self, ip_address: str) -> bool:
        """Add a blackhole route for one IP.

        Returns:
            True if the IP is blocked, by a new route or one already there.

        Raises:
            LinuxClientError: If the route could not be added.
        """
        return self._change_one(ip_address, self.add_null_routes_bulk)

    def remove_null_route(self, ip_address: str) -> bool:
        """Remove the application's blackhole route for one IP.

        Returns:
            True if no owned route is left. Manual routes are not touched.

        Raises:
            LinuxClientError: If the route could not be removed.
        """
        return self._change_one(ip_address, self.remove_null_routes_bulk)

    def _change_one(self, ip_address: str, bulk) -> bool:
        try:
            result = bulk([ip_address])
        except DeviceError as e:
            raise LinuxClientError(str(e)) from e
        if result["failed"]:
            raise LinuxClientError(
                f"Null route change for {ip_address} failed on {self.host}: "
                f"{result['failed'][0]['error']}")
        return True

    def add_null_routes_bulk(self, ip_addresses: list) -> dict:
        """Add owned blackhole routes. See ``_change_routes`` for the result."""
        return self._change_routes(ip_addresses, "add")

    def remove_null_routes_bulk(self, ip_addresses: list) -> dict:
        """Remove owned blackhole routes. See ``_change_routes`` for the result."""
        return self._change_routes(ip_addresses, "remove")

    def probe(self) -> ProbeResult:
        """Log in and say why that failed, if it did."""
        return probe_session(lambda: self._connect().close(),
                             f"Health check failed on {self.host}")

    def check_health(self) -> bool:
        """Check if SSH connection can be established.

        Returns:
            True if connection succeeds, False otherwise.
        """
        return self.probe().kind is None

    def get_route_table(self) -> RouteTable:
        """Read the IPv4 and IPv6 routes, telling owned routes from manual ones.

        On a limited `ip` no route counts as owned.

        Raises:
            DeviceError: If the table cannot be read or parsed.
        """
        try:
            client = self._connect()
            try:
                return self._read_table(client, self._is_limited(client))
            finally:
                client.close()
        except Exception as e:
            raise device_error(e, f"Reading routes failed on {self.host}") from e

    def get_blackhole_routes(self) -> set:
        """Query current blackhole routes on the device via SSH.

        Runs 'ip route show type blackhole' and parses the output to extract
        IP addresses/CIDRs.

        Returns:
            Set of IP address strings currently blackholed on the device.

        Raises:
            LinuxClientError: If the SSH command fails.
        """
        try:
            client = self._get_ssh_client()
            try:
                exit_status, out_text, err_text = self._run_cmd(
                    client, "ip route show type blackhole"
                )
                if exit_status != 0:  # silence is not an empty table
                    raise LinuxClientError(
                        f"Failed to query blackhole routes on {self.host}: {err_text}"
                    )
                routes = set()
                for line in out_text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    # Format: "blackhole <ip/cidr> ..." — second token is the IP/CIDR
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "blackhole":
                        routes.add(parts[1])
                logger.info(
                    "Retrieved %d blackhole routes from %s", len(routes), self.host
                )
                return routes
            finally:
                client.close()
        except LinuxClientError:
            raise
        except Exception as e:
            raise LinuxClientError(
                f"SSH error querying blackhole routes on {self.host}: {e}"
            ) from e

    # --- BaseDeviceClient adapter methods ---

    def add_rules_bulk(self, ip_addresses: list) -> dict:
        """Adapter for BaseDeviceClient interface. Delegates to add_null_routes_bulk."""
        return self.add_null_routes_bulk(ip_addresses)

    def remove_rules_bulk(self, ip_addresses: list) -> dict:
        """Adapter for BaseDeviceClient interface. Delegates to remove_null_routes_bulk."""
        return self.remove_null_routes_bulk(ip_addresses)




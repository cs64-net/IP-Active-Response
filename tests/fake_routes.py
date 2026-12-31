"""Fake null route devices. Only the SSH transport is replaced.

``FakeLinux`` keeps a route table and answers the commands LinuxClient sends,
printing routes the way iproute2 or BusyBox `ip` does. A command it does not
know fails the test.
"""

import html
import ipaddress
import re
import shlex

import requests

from clients.linux_client import LinuxClient

PROTO_NAMES = {"boot": "3", "kernel": "2", "static": "4"}


class Route:
    def __init__(self, dst, type="blackhole", proto="boot", metric=None, extra="", table="main"):
        self.net = ipaddress.ip_network(dst)
        self.type = type
        self.proto = proto
        self.metric = metric
        self.extra = extra
        self.table = table

    def key(self):
        return (self.net, self.type, self.proto, self.metric, self.table)

    def show(self, proto=True, names=None):
        dest = str(self.net)
        if self.net.prefixlen == 0:
            dest = "default"
        elif self.net.prefixlen == self.net.max_prefixlen:
            dest = str(self.net.network_address)
        parts = [] if self.type == "unicast" else [self.type]
        parts.append(dest)
        if self.extra:
            parts.append(self.extra)
        if proto and self.proto != "boot":
            parts += ["proto", (names or {}).get(self.proto, self.proto)]
        if self.metric is not None:
            parts += ["metric", str(self.metric)]
        if self.net.version == 6:
            parts.append("pref medium")
        return " ".join(parts) + " "


class FakeLinux:
    """One Linux host. ``busybox`` selects the limited `ip`."""

    def __init__(self, *routes, busybox=False):
        self.routes = list(routes)
        self.busybox = busybox
        self.ignores_proto = False  # delete matches any protocol
        self.rejects_proto = False
        self.rt_protos = "0 unspec\n3 boot\n4 static\n"
        self.proto_names = {}       # number -> name printed by iproute2
        self.commands = []
        self.fail = {}              # exact read command -> (status, stdout, stderr)
        self.before_batch = None    # called once, just before the next batch runs

    def install(self, monkeypatch):
        class Session:
            def close(self):
                pass

        monkeypatch.setattr(LinuxClient, "_get_ssh_client", lambda client: Session())
        monkeypatch.setattr(LinuxClient, "_run_cmd", lambda client, ssh, cmd: self.run(cmd))
        return LinuxClient("linux.invalid", 22, "root")

    def snapshot(self):
        return sorted(str(r.key()) for r in self.routes)

    def find(self, dst):
        net = ipaddress.ip_network(dst)
        return [r for r in self.routes if r.net == net and r.table == "main"]

    def changes(self):
        """Commands that could change the route table."""
        return [c for c in self.commands
                if any(f"route {v} " in c for v in ("add", "del", "replace"))]

    def run(self, cmd):
        self.commands.append(cmd)
        if cmd in self.fail:
            return self.fail[cmd]
        if cmd.startswith("bash -c "):
            script = shlex.split(cmd)[2]
            if script.startswith("for d in /etc/iproute2"):
                return 0, self.rt_protos, ""
            return self._batch(script)
        if cmd == "ip -V":
            if self.busybox:
                return 1, "", "BusyBox v1.36.1 multi-call binary."
            return 0, "ip utility, iproute2-6.1.0", ""
        return self._ip(shlex.split(cmd))

    def _batch(self, script):
        """Run `e=$({ a && b; } 2>&1) && echo OK t || echo ERR t ...` steps."""
        if self.before_batch:
            hook, self.before_batch = self.before_batch, None
            hook()
        output = []
        for step in script.split(" ; e=$("):
            body, _, tail = step.partition("; } 2>&1) && echo OK ")
            target = shlex.split(tail.split(" || ")[0])[0]
            commands = body.split("{ ", 1)[1]
            status, error = self._shell(commands)
            output.append(f"OK {target}" if status == 0 else f"ERR {target} {error}")
        return 0, "\n".join(output), ""

    def _shell(self, commands):
        """Evaluate `&&`, `||`, `;`, `{ }` and `false`. Returns (status, stderr)."""
        tokens = [t.strip() for t in re.split(r"(&&|\|\||[;{}])", commands) if t.strip()]
        errors = []

        def sequence(run):
            status = and_or(run)
            while tokens and tokens[0] == ";":
                tokens.pop(0)
                if tokens and tokens[0] != "}":
                    status = and_or(run)
            return status

        def and_or(run):
            status = term(run)
            while tokens and tokens[0] in ("&&", "||"):
                wanted = (status == 0) == (tokens.pop(0) == "&&")
                result = term(run and wanted)
                if wanted:
                    status = result
            return status

        def term(run):
            token = tokens.pop(0)
            if token == "{":
                status = sequence(run)
                assert tokens.pop(0) == "}"
                return status
            if not run or token == "false":
                return int(token == "false")
            status, _, error = self._ip(shlex.split(token))
            errors.append(error)
            return status

        status = sequence(True)
        assert not tokens, tokens
        return status, " ".join(e for e in errors if e)

    def _ip(self, args):
        assert args.pop(0) == "ip"
        version = 4
        if args[0] == "-6":
            version = 6
            args.pop(0)
        assert args.pop(0) == "route"
        verb = args.pop(0)
        if verb == "show":
            return self._show(args, version)
        assert args.pop(0) == "blackhole"
        net = ipaddress.ip_network(args.pop(0))
        assert net.version == version
        opts = dict(zip(args[::2], args[1::2]))
        if "proto" in opts and self.rejects_proto:
            return 1, "", "ip: invalid argument 'proto' to 'ip'"
        proto = opts.get("proto")
        proto = next((n for n, v in PROTO_NAMES.items() if v == proto), proto)
        metric = int(opts["metric"]) if "metric" in opts else None
        same = [r for r in self.routes if r.net == net and r.table == "main"]
        if verb == "del":
            for r in same:
                if r.type == "blackhole" and (metric is None or r.metric == metric) and (
                        proto is None or self.ignores_proto or r.proto == proto):
                    self.routes.remove(r)
                    return 0, "", ""
            return 2, "", "RTNETLINK answers: No such process"
        occupied = [r for r in same if r.metric == metric]
        if occupied:
            if verb == "add":
                return 2, "", "RTNETLINK answers: File exists"
            self.routes.remove(occupied[0])
        self.routes.append(Route(str(net), proto=proto or "boot", metric=metric))
        return 0, "", ""

    def _show(self, args, version):
        opts = dict(zip(args[::2], args[1::2]))
        table = opts.get("table", "main")
        routes = [r for r in self.routes if r.net.version == version
                  and (table == "all" or r.table == table)]
        proto = opts.get("proto")
        if proto and not self.busybox:  # BusyBox ignores the filter
            routes = [r for r in routes if PROTO_NAMES.get(r.proto, r.proto) == proto]
        show_proto = not self.busybox and not proto
        return 0, "\n".join(r.show(show_proto, self.proto_names) for r in routes), ""


# --- pfSense: only requests.Session is replaced ---


class PfRoute:
    def __init__(self, network, gateway=None, descr="", disabled=False):
        self.network = network
        self.gateway = gateway or ("Null6" if ":" in network else "Null4")
        self.descr = descr
        self.disabled = disabled


class _Response:
    status_code = 200

    def __init__(self, text):
        self.text = text

    def raise_for_status(self):
        pass


class FakePfSense:
    """One pfSense web interface, with the markup of system_routes.php.

    Like pfSense: <tbody> is not closed, row ids are list positions, a save or
    delete returns the list page, and the form rejects a destination that any
    route already uses.
    """

    password = "placeholder"

    def __init__(self, *routes):
        self.routes = list(routes)
        self.dirty = False
        self.apply_fails = False
        self.applies = 0
        self.posts = []             # posted form data, login excluded
        self.route_page_gets = 0
        self.routes_page = None     # replaces the list page
        self.fail_delete_of = None  # destination whose delete loses the connection

    def install(self, monkeypatch):
        import clients.pfsense_client as module

        device = self

        class Session:
            verify = True

            def get(self, url, **kwargs):
                return _Response(device.get(url.split("/", 3)[3]))

            def post(self, url, data, **kwargs):
                return _Response(device.post(url.split("/", 3)[3], data))

        monkeypatch.setattr(module.requests, "Session", Session)
        return module.PfSenseClient("pfsense.invalid", "admin", "placeholder")

    def destinations(self):
        return [r.network for r in self.routes]

    def _page(self, body):
        return ("<html><body><input type='hidden' name='__csrf_magic' value=\"token\" />"
                f"{body}</body></html>")

    def _login_form(self):
        return self._page('<input name="usernamefld"><input name="passwordfld">')

    def _list(self, message=""):
        if self.routes_page is not None:
            return self.routes_page
        if self.dirty:
            message += ('<div class="alert alert-warning clearfix"><form method="post">'
                        '<button type="submit" name="apply">Apply Changes</button></form></div>')
        rows = ""
        for i, r in enumerate(self.routes):
            toggle = ("fa-regular fa-square-check", "Enable route") if r.disabled else (
                "fa-solid fa-ban", "Disable route")
            rows += f"""
                <tr{' class="disabled"' if r.disabled else ''}>
                    <td title="Route"><i class="fa-regular fa-circle-check"></i></td>
                    <td>\n\t\t{r.network.lower()}\t</td>
                    <td>\n\t\t{r.gateway} - 127.0.0.1\t</td>
                    <td></td>
                    <td>\n\t\t{html.escape(r.descr)}\t</td>
                    <td>
                        <a href="system_routes_edit.php?id={i}" class="fa-solid fa-pencil"></a>
                        <a href="?act=toggle&amp;id={i}" class="{toggle[0]}" title="{toggle[1]}" usepost></a>
                        <a href="system_routes.php?act=del&amp;id={i}" class="fa-solid fa-trash-can" usepost></a>
                    </td>
                </tr>"""
        return self._page(
            f'{message}<div class="table-responsive"><table class="table table-rowdblclickedit">'
            "<thead><tr><th></th><th>Network</th><th>Gateway</th><th>Interface</th>"
            f"<th>Description</th><th>Actions</th></tr></thead><tbody>{rows}\n</table></div>"
            '<div class="alert alert-warning clearfix">Route enabled</div>')

    def get(self, path):
        if path == "index.php":
            return self._login_form()
        if path == "system_routes.php":
            self.route_page_gets += 1
            return self._list()
        if path == "firewall_aliases.php":  # no aliases
            return self._page("<table><tr><th>Name</th><th>Type</th><th>Values</th></tr></table>")
        assert path == "system_routes_edit.php", path
        return self._page("<form></form>")

    def post(self, path, data):
        assert data["__csrf_magic"] == "token"
        if path == "index.php":
            if data["passwordfld"] != self.password:
                return self._login_form()
            return self._page("Dashboard")
        self.posts.append(data)
        if path == "system_routes_edit.php":
            network = f"{data['network']}/{data['network_subnet']}"
            if network in self.destinations():
                return self._page(
                    '<div class="alert alert-danger input-errors"><p>The following input errors '
                    "were detected:</p><ul><li>A route to these destination networks already "
                    f"exists: {network}</li></ul></div>")
            self.routes.append(PfRoute(network, data["gateway"], data["descr"]))
            self.dirty = True
            return self._list()
        assert path == "system_routes.php", path
        if "apply" in data:
            self.applies += 1
            if self.apply_fails:
                return self._list('<div class="alert alert-warning clearfix">There was a '
                                  "problem applying the changes.</div>")
            self.dirty = False
            return self._list('<div class="alert alert-success clearfix">The changes have been '
                              "applied successfully.</div>")
        assert data["act"] == "del"
        if self.routes[int(data["id"])].network == self.fail_delete_of:
            raise requests.exceptions.ConnectionError("connection reset")
        del self.routes[int(data["id"])]
        self.dirty = True
        return self._list()

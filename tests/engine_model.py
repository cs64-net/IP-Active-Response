"""Stateful model of the blocklist and the devices for the engine property tests.

The application code runs unchanged: ``RulesEngine``, the queue, the
orchestrator and the Linux and pfSense clients. Only the device transports are
fakes. ``EngineModel`` holds one device of each kind:

- ``plain``: a ``FakeFleet`` device, which holds whatever it was sent.
- ``linux`` and ``pfsense``: null route devices. They hold owned routes, except
  for IPs a manual null route already covers.

Typical use::

    with temp_db() as (db, monkeypatch):
        model = EngineModel(db, monkeypatch, manual=["203.0.113.64/28"])
        model.block([IP])
        model.settle()
        model.assert_converged()
"""

import ipaddress
import shutil
import tempfile
import threading
from collections import deque
from contextlib import contextmanager
from pathlib import Path

import pytest

import clients.pfsense_client as pfsense
from clients.base_client import BaseDeviceClient
from clients.errors import DeviceError
from clients.linux_client import LinuxClient
from clock_fake import FakeClock
from config import Config
from database import get_db, init_db
from engine_fakes import FakeFleet, add_device, query
from fake_routes import FakeLinux, FakePfSense, PfRoute, Route
from services import connectivity, device_records, push_orchestrator, recovery
from services.push_orchestrator import PushOrchestrator
from services.queue_processor import QueueProcessor
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import _UNFINISHED, RulesEngine, cleanup_audit_log
from test_client_pfsense import FakeAliases, rules_page

WAIT = 10
USER = "analyst"
DEVICES = ("plain", "linux", "pfsense")

# Transient faults of one device call:
#   unreachable  nothing is applied
#   lost         the change is applied but the answer never arrives
#   partial      every second IP is applied, the others are rejected
FAULTS = ("unreachable", "lost", "partial")

_template = None


@contextmanager
def temp_db():
    """Yield ``(db_path, monkeypatch)`` for one example, then undo both.

    ``init_db`` runs once; every example starts from a copy of its database.
    """
    global _template
    if _template is None:
        _template = Path(tempfile.mkdtemp(prefix="ipar_model_")) / "template.db"
        init_db(str(_template))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        path = str(Path(folder) / "engine.db")
        shutil.copy(_template, path)
        with pytest.MonkeyPatch.context() as monkeypatch:
            monkeypatch.setattr(Config, "DATABASE_PATH", path)
            yield path, monkeypatch


class _Faulty(BaseDeviceClient):
    """Puts the model's faults and in-flight changes in front of a client."""

    def __init__(self, model, name, client):
        self.model, self.name, self.client = model, name, client

    def _call(self, method, ips):
        during = self.model.during[self.name]
        if during:  # the blocklist changes while this call is in flight
            during.popleft()()
        faults = self.model.faults[self.name]
        fault = faults.popleft() if faults else None
        if fault == "unreachable":
            raise DeviceError("unreachable", "connection refused")
        if fault == "partial":
            result = getattr(self.client, method)(ips[::2])
            result["failed"] = list(result["failed"]) + [
                {"ip": ip, "error": "rejected by device"} for ip in ips[1::2]]
            return result
        result = getattr(self.client, method)(ips)
        if fault == "lost":
            raise DeviceError("timeout", "no answer")
        return result

    def _read(self, method):
        if self.name in getattr(self.model, "down", ()):
            raise DeviceError("unreachable", "connection refused")
        return getattr(self.client, method)()

    def get_route_table(self):
        return self._read("get_route_table")

    def read_block_state(self):
        return self._read("read_block_state")

    @property
    def limited(self):
        return getattr(self.client, "limited", None)

    def add_rules_bulk(self, ip_addresses):
        return self._call("add_rules_bulk", list(ip_addresses))

    def remove_rules_bulk(self, ip_addresses):
        return self._call("remove_rules_bulk", list(ip_addresses))

    def check_health(self):
        return True


class EngineModel:
    def __init__(self, db_path, monkeypatch, manual=()):
        """*manual* lists destinations that have a manual null route on both
        null route devices before the application starts."""
        self.db = db_path
        self.clock = FakeClock().install(monkeypatch)
        self.listed = set()
        self._changes = threading.Lock()
        self.manual = [ipaddress.ip_network(m) for m in manual]
        self.faults = {name: deque() for name in DEVICES}
        self.during = {name: deque() for name in DEVICES}

        # Enough attempts that transient faults never end a row
        with get_db(db_path) as conn:
            conn.execute("UPDATE app_settings SET max_retry_attempts = 20")
        self.ids = {
            "plain": add_device(db_path, "cisco_ios"),
            "linux": add_device(db_path, "linux"),
            "pfsense": add_device(db_path, "pfsense"),
        }

        self.fleet = FakeFleet().install(monkeypatch)
        self.linux = FakeLinux(*(Route(m) for m in manual))
        self.linux.install(monkeypatch)
        self.pfsense = FakePfSense(*(PfRoute(m) for m in manual))
        self.pfsense.install(monkeypatch)
        factories = {
            "plain": ("cisco_ios", self.fleet.client),
            "linux": ("linux", lambda d: LinuxClient("linux.invalid", 22, "root")),
            "pfsense": ("pfsense", lambda d: pfsense.PfSenseClient(
                "pfsense.invalid", "admin", self.pfsense.password)),
        }
        for name, (device_type, factory) in factories.items():
            monkeypatch.setitem(
                push_orchestrator.CLIENT_REGISTRY, device_type,
                lambda d, n=name, f=factory: _Faulty(self, n, f(d)))

        self.rules = RulesEngine(db_path)
        self.orchestrator = PushOrchestrator(db_path)

    def close(self):
        # Every poll has already waited for the workers
        self.orchestrator._pool.shutdown(wait=False)

    # --- rules ---

    # In-flight changes run on the device workers, so each commit and its update
    # of ``listed`` happen under one lock, or their orders could differ

    def block(self, ips):
        with self._changes:
            self.listed.update(
                self.rules.process_block(list(ips), USER, skip_invalid=True)["ips_added"])

    def unblock(self, ips):
        with self._changes:
            self.listed.difference_update(
                self.rules.process_unblock(list(ips), USER)["ips_removed"])

    def poll(self, advance=0):
        self.clock.advance(advance)
        self._recover()
        self.orchestrator.process_pending_operations()
        assert self.orchestrator.wait_idle(WAIT), "a device worker did not finish"

    def _recover(self):
        """A reachability check reaches every offline device, then Recovery runs."""
        for row in query(self.db, "SELECT id FROM managed_devices WHERE status = 'offline'"):
            connectivity.record_reached(row["id"], by_call=False)
        recovery.run(self.db)

    def settle(self, polls=30):
        """Stop all faults and run the queue until nothing is left to send."""
        for name in DEVICES:
            self.faults[name].clear()
            self.during[name].clear()
        for _ in range(polls):
            self.poll(advance=3600)
            if not query(self.db, f"SELECT 1 FROM operation_queue WHERE {_UNFINISHED}"):
                return
        raise AssertionError("the queue did not become idle")

    # --- state ---

    def held(self):
        """Networks each device blocks because of the application."""
        net = ipaddress.ip_network
        return {
            "plain": {net(ip) for ip in self.fleet.device(self.ids["plain"]).present},
            "linux": {r.net for r in self.linux.routes if r.proto == "201"},
            "pfsense": {net(r.network) for r in self.pfsense.routes
                        if r.descr.startswith(pfsense.ROUTE_TAG)},
        }

    def manual_routes(self):
        return {
            "linux": sorted(str(r.net) for r in self.linux.routes if r.proto != "201"),
            "pfsense": sorted(r.network for r in self.pfsense.routes
                              if not r.descr.startswith(pfsense.ROUTE_TAG)),
        }

    def assert_converged(self):
        entries = {r["ip_address"] for r in query(
            self.db, "SELECT ip_address FROM block_entries")}
        assert entries == self.listed
        listed = {ipaddress.ip_network(ip) for ip in entries}
        uncovered = {ip for ip in listed if not any(
            ip.version == m.version and ip.subnet_of(m) for m in self.manual)}
        assert self.held() == {
            "plain": listed, "linux": uncovered, "pfsense": uncovered}
        untouched = sorted(str(m) for m in self.manual)
        assert self.manual_routes() == {"linux": untouched, "pfsense": untouched}
        assert query(self.db, "SELECT * FROM operation_queue "
                              "WHERE status != 'completed' "
                              "AND IFNULL(failure_kind, '') != 'offline'") == []


# --- Outages, restarts, sweeps, reboots and crashes (Properties 15 and 20) ---


class Crash(BaseException):
    """The process dies: no ``except Exception`` handler runs."""


class InlinePool:
    """Stands in for the orchestrator's thread pool.

    Workers run on the test thread, one after another, once the poll has
    returned, so every example is deterministic and a ``Crash`` reaches the test.
    """

    def __init__(self):
        self.jobs = deque()

    def submit(self, function, *args):
        self.jobs.append((function, args))

    def run(self):
        waiting = []
        while self.jobs:
            function, args = self.jobs.popleft()
            # args[0] is the device id. A poll during a sweep's read cannot run
            # the worker of the device being read: it would wait for the lock
            if push_orchestrator.device_lock(args[0]).locked():
                waiting.append((function, args))
            else:
                function(*args)
        self.jobs.extend(waiting)

    def shutdown(self, **kwargs):
        self.jobs.clear()


class _Unreliable(_Faulty):
    """One device call of an ``OutageModel``.

    Besides ``FAULTS``: ``auth``, ``config``, ``capacity``, ``rejected`` and
    ``timeout`` apply nothing and fail the call. ``crash_before`` dies with the
    records committed and nothing applied, ``crash_after`` with the change
    applied and nothing recorded, ``crash_checkpoint`` inside the checkpoint.
    """

    def _call(self, method, ips):
        model, name = self.model, self.name
        during = model.during[name]
        if during:
            during.popleft()()
        faults = model.faults[name]
        fault = faults.popleft() if faults else None
        if name in model.down or fault == "unreachable":
            raise DeviceError("unreachable", "connection refused")
        if fault in ("auth", "config", "capacity", "rejected", "timeout"):
            raise DeviceError(fault, f"injected {fault}")
        if fault == "crash_before":
            raise Crash()
        result = getattr(self.client, method)(ips[::2] if fault == "partial" else ips)
        if fault == "crash_after":
            raise Crash()
        if fault == "lost":
            raise DeviceError("timeout", "no answer")
        if fault == "crash_checkpoint":
            model.crash_checkpoint = True
        if fault == "partial":
            result["failed"] = list(result["failed"]) + [
                {"ip": ip, "error": "rejected by device"} for ip in ips[1::2]]
        return result


class OutageModel(EngineModel):
    """``EngineModel`` driven by the real ``QueueProcessor``.

    Adds a pfSense alias device (``alias``), and devices that can be down,
    reboot and be decommissioned. A down device fails every call and read.
    Nothing tells the application: it finds out by a call or a ``check``.
    """

    NAMES = (*DEVICES, "alias")

    def __init__(self, db_path, monkeypatch, manual=(), max_attempts=20):
        super().__init__(db_path, monkeypatch, manual=manual)
        self.orchestrator._pool.shutdown(wait=False)
        self.faults["alias"], self.during["alias"] = deque(), deque()
        self.during_read = deque()  # run after a sweep has read a device
        self.down = set()
        self.decommissioned = set()
        self.rebooted = False
        self.crash_checkpoint = False
        self.ids["alias"] = add_device(
            db_path, "pfsense", block_method="floating_rule", hostname="alias.invalid")
        self.names = {device_id: name for name, device_id in self.ids.items()}
        with get_db(db_path) as conn:
            conn.execute("UPDATE app_settings SET max_retry_attempts = ?, "
                         "audit_retention_days = 1", (max_attempts,))
            conn.execute(
                "UPDATE managed_devices SET web_username = 'admin', web_password = ? "
                "WHERE device_type = 'pfsense'", (self.pfsense.password,))
        self._install_alias(monkeypatch)

        factories = {
            "cisco_ios": self.fleet.client,
            "linux": lambda d: LinuxClient("linux.invalid", 22, "root"),
            "pfsense": lambda d: pfsense.PfSenseClient(
                d["hostname"], "admin", self.pfsense.password,
                block_method=d["block_method"], alias_name=d["group_name"]),
        }
        for device_type, factory in factories.items():
            monkeypatch.setitem(
                push_orchestrator.CLIENT_REGISTRY, device_type,
                lambda d, f=factory: _Unreliable(self, self.names[d["id"]], f(d)))

        read_state = ReconciliationEngine.get_actual_state

        def get_actual_state(engine, device):
            if self.names[device["id"]] in self.down:
                raise DeviceError("unreachable", "connection refused")
            state = read_state(engine, device)
            if self.during_read:
                self.during_read.popleft()()
            return state

        monkeypatch.setattr(ReconciliationEngine, "get_actual_state", get_actual_state)

        resolve = device_records.resolve_failures

        def resolve_failures(*args):  # inside the checkpoint transaction
            if self.crash_checkpoint:
                self.crash_checkpoint = False
                raise Crash()
            return resolve(*args)

        monkeypatch.setattr(device_records, "resolve_failures", resolve_failures)
        self._start()

    def _install_alias(self, monkeypatch):
        """Serve ``alias.invalid`` from the alias fake, the rest from ``pfsense``."""
        routes = pfsense.requests.Session
        self.aliases = FakeAliases()
        self.aliases.rules = rules_page("SOC_BLOCKLIST")
        self.aliases.install(monkeypatch)
        aliases = pfsense.requests.Session
        FakePfSense().install(monkeypatch)  # the alias device has no routes
        no_routes = pfsense.requests.Session

        class Session:
            verify = True

            def __init__(self):
                self.sessions = {False: routes(), True: aliases()}
                self.no_routes = no_routes()

            def get(self, url, **kwargs):
                if "//alias.invalid" in url and "system_routes" in url:
                    return self.no_routes.get(url, **kwargs)
                return self.sessions["//alias.invalid" in url].get(url, **kwargs)

            def post(self, url, data, **kwargs):
                return self.sessions["//alias.invalid" in url].post(url, data, **kwargs)

        monkeypatch.setattr(pfsense.requests, "Session", Session)

    def _start(self):
        self.processor = QueueProcessor(self.db)
        self.orchestrator = self.processor.orchestrator
        self.orchestrator._pool.shutdown(wait=False)
        self.orchestrator._pool = InlinePool()

    # --- events ---

    def poll(self, advance=0):
        self.clock.advance(advance)
        try:
            self.processor.poll()
            self.orchestrator._pool.run()
        except Crash:
            self.restart()

    def restart(self):
        self.close()
        self.crash_checkpoint = False
        self._start()
        self.orchestrator.reset_in_progress()

    def outage(self, name):
        self.down.add(name)

    def recover(self, name):
        self.down.discard(name)

    def exists(self, name):
        return bool(query(self.db, "SELECT 1 FROM managed_devices WHERE id = ?",
                          (self.ids[name],)))

    def check(self, name):
        """The status monitor's scheduled check of one device."""
        if not self.exists(name):
            return
        if name in self.down:
            connectivity.record_unreachable(
                self.ids[name], scheduled_check=True, db_path=self.db)
        else:
            connectivity.record_reached(
                self.ids[name], by_call=False, scheduled_check=True, db_path=self.db)

    def sweep(self):
        ReconciliationEngine(self.db).run_reconciliation()

    def cleanup(self):
        self.clock.advance(2 * 86400)
        cleanup_audit_log(self.db)

    def reboot(self, name):
        """The device loses everything the application put on it."""
        self.rebooted = True
        if name == "plain":
            self.fleet.device(self.ids[name]).present.clear()
        elif name == "linux":
            self.linux.routes[:] = [r for r in self.linux.routes if r.proto != "201"]
        elif name == "pfsense":
            self.pfsense.routes[:] = [r for r in self.pfsense.routes
                                      if not r.descr.startswith(pfsense.ROUTE_TAG)]
        else:
            self.aliases.aliases.clear()

    def decommission(self, name):
        if self.exists(name):
            self.decommissioned.add(name)
            self.rules.decommission_device(self.ids[name], cleanup=True)

    def sync(self, name):
        if self.exists(name):
            self.rules.onboard_device(self.ids[name])

    def settle(self, rounds=4):
        """End every outage and fault, then let the engine run.

        Only a reboot needs the periodic re-push, so without one it is disabled
        and recovery, retries and sweeps have to converge on their own.
        """
        self.down.clear()
        self.during_read.clear()
        for name in self.NAMES:
            self.faults[name].clear()
            self.during[name].clear()
        with get_db(self.db) as conn:
            conn.execute("UPDATE app_settings SET full_resync_interval_hours = ?",
                         (24 if self.rebooted else 0,))
        for _ in range(rounds):
            for name in self.NAMES:
                self.check(name)
            self.poll(advance=25 * 3600 if self.rebooted else 3600)
            self.poll(advance=3600)
            self.sweep()
            self.poll(advance=3600)

    # --- state ---

    def held(self):
        held = super().held()
        alias = {entry for a in self.aliases.aliases for entry in a["entries"]}
        held["alias"] = {ipaddress.ip_network(entry) for entry in alias}
        return held

    def assert_converged(self):
        entries = {r["ip_address"] for r in query(
            self.db, "SELECT ip_address FROM block_entries")}
        assert entries == self.listed
        listed = {ipaddress.ip_network(ip) for ip in entries}
        uncovered = {ip for ip in listed if not any(
            ip.version == m.version and ip.subnet_of(m) for m in self.manual)}
        expected = {"plain": listed, "linux": uncovered,
                    "pfsense": uncovered, "alias": listed}
        for name in self.decommissioned:
            assert not self.exists(name), f"{name} was not deleted after its cleanup"
            expected[name] = set()
        assert self.held() == expected
        untouched = sorted(str(m) for m in self.manual)
        assert self.manual_routes() == {"linux": untouched, "pfsense": untouched}
        assert query(self.db, f"SELECT * FROM operation_queue WHERE {_UNFINISHED}") == []

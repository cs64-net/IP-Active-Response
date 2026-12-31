"""Engine benchmark at Reference_Scale: 50,000 blocked IPs, 20 mixed devices.

Counts SQL statements, SQLite connections opened and device client calls for
block, unblock, onboarding, feed sync, reconciliation and cleanup. Also runs the
Fleet_Scale and List_View workloads of `benchmark_scale.py`. Uses fake
device clients and temporary databases; network connections are refused.

    python scripts/benchmark_engine.py [SOURCE_ROOT] [--output FILE]

SOURCE_ROOT is the checkout to measure (default: this repository). Each
workload runs in its own process with a time limit. A workload phase that
raises is recorded as "failed", and one that exceeds the limit as "timed_out"
with the counts reached so far.
"""

import argparse
import json
import logging
import math
import os
import platform
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

IP_COUNT = 50_000
CHUNK = 500
CLOUD_LIMITS = {"aws_waf": 500, "azure_nsg": 200, "gcp_firewall": 200, "oci_nsg": 50}
FEED_CHANGE = 5_000
RECONCILE_MISSING = 1_000
AUDIT_ROWS = 200_000
QUEUE_ROWS = 2_000

# (device_type, block_method); the last entry is the device that onboarding adds.
DEVICES = [
    ("linux", "null_route"), ("linux", "null_route"),
    ("pfsense", "null_route"), ("pfsense", "null_route"), ("pfsense", "floating_rule"),
    ("cisco_ios", None), ("cisco_ios", None), ("cisco_asa", None),
    ("fortinet", "address_group"), ("fortinet", "address_group"),
    ("palo_alto", "address_group"), ("palo_alto", "address_group"),
    ("unifi", None),
    ("aws_waf", "cloud_api"), ("azure_nsg", "cloud_api"),
    ("gcp_firewall", "cloud_api"), ("oci_nsg", "cloud_api"),
    ("juniper_srx", "address_group"), ("checkpoint", "address_group"),
    ("linux", "null_route"),
]
assert len(DEVICES) == 20

_real_connect = sqlite3.connect


def make_ips(count, first=0):
    """Distinct public-range host addresses in the stored /32 form."""
    return [f"{11 + (i >> 16)}.{(i >> 8) & 255}.{i & 255}.1/32"
            for i in range(first, first + count)]


# ---------------------------------------------------------------- counting

class Counters:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        self.sql = self.connections = self.calls = self.call_ips = 0

    def statement(self, text):
        if not text.startswith("--"):  # trigger/FK sub-program markers
            with self.lock:
                self.sql += 1

    def call(self, ips=0):
        with self.lock:
            self.calls += 1
            self.call_ips += ips

    def snapshot(self):
        return {"sql_statements": self.sql, "db_connections": self.connections,
                "device_calls": self.calls, "device_call_ips": self.call_ips}


counters = Counters()


def _counting_connect(*args, **kwargs):
    conn = _real_connect(*args, **kwargs)
    with counters.lock:
        counters.connections += 1
    conn.set_trace_callback(counters.statement)
    return conn


class ErrorLog(logging.Handler):
    """Keep a count and a sample of engine errors, which the engine swallows."""

    def __init__(self):
        super().__init__(logging.ERROR)
        self.count = 0
        self.samples = []

    def emit(self, record):
        self.count += 1
        message = record.getMessage()
        if record.exc_info:
            message += f" ({type(record.exc_info[1]).__name__}: {record.exc_info[1]})"
        message = message[:200]
        if len(self.samples) < 3 and message not in self.samples:
            self.samples.append(message)


# ---------------------------------------------------------------- fakes

class FakeClient:
    """Accepts every rule; answers state reads from a preset set."""

    def __init__(self, state=frozenset()):
        self.state = state

    def add_rules_bulk(self, ips):
        counters.call(len(ips))
        return {"success": list(ips), "failed": [], "skipped": []}

    remove_rules_bulk = add_rules_bulk

    def check_health(self):
        counters.call()
        return True

    def _read(self, *_args):
        counters.call()
        return set(self.state)

    get_blackhole_routes = get_static_routes = get_alias_entries = _read

    def get_route_table(self):
        # Only called by source trees that have route ownership
        from clients.null_routes import Route, RouteTable, parse_destination
        return RouteTable(Route(parse_destination(ip), True, True, ip)
                          for ip in self._read())


def refuse_network():
    def refuse(*_args, **_kwargs):
        raise OSError("network access is disabled in the benchmark")
    socket.socket.connect = refuse
    socket.create_connection = refuse


# ---------------------------------------------------------------- environment

class Env:
    """A temporary database plus the engine imported from the source root."""

    def __init__(self, root, db_path):
        self.db_path = db_path
        self.measured = {}  # extra results of the running phase
        os.environ["DATABASE_PATH"] = db_path
        sys.path.insert(0, root)
        from config import Config
        Config.DATABASE_PATH = db_path
        import database
        from services import push_orchestrator, rules_engine
        if not os.path.abspath(database.__file__).startswith(os.path.abspath(root) + os.sep):
            raise RuntimeError(f"engine imported from {database.__file__}, not from {root}")
        database.init_db(db_path)
        self.po = push_orchestrator
        self.rules = rules_engine
        wrap = getattr(push_orchestrator, "_with_tls_setting", lambda factory: factory)
        for name in list(push_orchestrator.CLIENT_REGISTRY):
            push_orchestrator.CLIENT_REGISTRY[name] = wrap(lambda device: FakeClient())
        # One device at a time, so counts repeat and lock timeouts do not skew them.
        self.sql("UPDATE app_settings SET concurrency_limit = 1, protected_ranges = ? WHERE id = 1",
                 [("10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16",)])

    def sql(self, statement, rows=((),)):
        """Run setup or inspection SQL without counting it."""
        conn = _real_connect(self.db_path)
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            with conn:
                if len(rows) == 1:
                    return conn.execute(statement, rows[0]).fetchall()
                conn.executemany(statement, rows)
        finally:
            conn.close()

    def add_devices(self, count=len(DEVICES)):
        self.sql(
            "INSERT INTO managed_devices (hostname, device_type, block_method, status, "
            "web_username, web_password, ssh_username, ssh_password) "
            "VALUES (?, ?, ?, 'online', 'bench', 'placeholder', 'bench', 'placeholder')",
            [(f"device-{i}.invalid", kind, method) for i, (kind, method) in enumerate(DEVICES[:count])])

    def add_blocklist(self, ips, added_by="bench", pushed=True):
        self.sql("INSERT INTO block_entries (ip_address, added_by) VALUES (?, ?)",
                 [(ip, added_by) for ip in ips])
        if pushed:
            self.sql("INSERT INTO push_statuses (block_entry_id, device_id, status) "
                     "SELECT b.id, d.id, 'success' FROM block_entries b, managed_devices d")
            # A current database also records what each device holds
            if self.sql("SELECT 1 FROM sqlite_master WHERE name = 'device_records'"):
                self.sql("INSERT INTO device_records (device_id, ip, confirmed) "
                         "SELECT d.id, b.ip_address, 1 FROM block_entries b, managed_devices d")

    def dispatch(self):
        """Poll until no operation is runnable now."""
        orchestrator = self.po.PushOrchestrator(self.db_path)
        previous = None
        while True:
            orchestrator.process_pending_operations()
            if hasattr(orchestrator, "wait_idle"):
                orchestrator.wait_idle(3600)
            pending = self.sql("SELECT COUNT(*) FROM operation_queue WHERE status = 'pending'")[0][0]
            if not pending:
                return
            if pending == previous:
                raise RuntimeError(f"dispatch made no progress with {pending} pending operations")
            previous = pending

    def outcome(self):
        def grouped(table):
            return dict(self.sql(f"SELECT status, COUNT(*) FROM {table} GROUP BY status"))
        return {"block_entries": self.sql("SELECT COUNT(*) FROM block_entries")[0][0],
                "operation_queue": grouped("operation_queue"),
                "push_statuses": grouped("push_statuses")}


# ---------------------------------------------------------------- workloads
# Each takes an Env, seeds it, and returns [(phase name, callable)].

def block(env):
    env.add_devices()
    ips = make_ips(IP_COUNT)
    result = {}

    def request():
        result.update(env.rules.RulesEngine(env.db_path).process_block(ips, "bench"))
        if len(result["ips_added"]) != len(ips):
            raise RuntimeError(f"blocked {len(result['ips_added'])}: {result['errors'][:3]}")

    def status():
        env.rules.RulesEngine(env.db_path).get_operation_status(result["operation_id"])

    return [("request", request), ("dispatch", env.dispatch), ("operation_status", status)]


def unblock(env):
    env.add_devices()
    ips = make_ips(IP_COUNT)
    env.add_blocklist(ips)

    def request():
        result = env.rules.RulesEngine(env.db_path).process_unblock(ips, "bench")
        if len(result["ips_removed"]) != len(ips):
            raise RuntimeError(f"removed {len(result['ips_removed'])}: {result['errors'][:3]}")

    return [("request", request), ("dispatch", env.dispatch)]


def onboarding(env):
    env.add_devices(len(DEVICES) - 1)
    env.add_blocklist(make_ips(IP_COUNT))
    kind, method = DEVICES[-1]
    env.sql("INSERT INTO managed_devices (hostname, device_type, block_method, status, "
            "ssh_username, ssh_password) VALUES ('new.invalid', ?, ?, 'online', 'bench', 'placeholder')",
            [(kind, method)])
    device_id = env.sql("SELECT MAX(id) FROM managed_devices")[0][0]
    return [("request", lambda: env.rules.RulesEngine(env.db_path).onboard_device(device_id)),
            ("dispatch", env.dispatch)]


def feed_sync(env):
    from services.diff_sync_engine import DiffSyncEngine
    env.add_devices()
    env.sql("INSERT INTO feeds (id, name, url) VALUES (1, 'bench', 'http://feed.invalid/list')")
    engine = DiffSyncEngine(env.db_path, env.rules.RulesEngine(env.db_path))
    first = set(make_ips(IP_COUNT))
    changed = set(make_ips(IP_COUNT, FEED_CHANGE))

    def refresh(ips):
        result = engine.apply_diff(1, "bench", engine.compute_diff(1, ips))
        if result.errors:
            raise RuntimeError(str(result.errors[:3]))

    return [("initial_refresh", lambda: refresh(first)),
            ("initial_dispatch", env.dispatch),
            ("unchanged_refresh", lambda: refresh(first)),
            ("changed_refresh", lambda: refresh(changed)),
            ("changed_dispatch", env.dispatch)]


def reconciliation(env):
    env.add_devices()
    ips = make_ips(IP_COUNT)
    env.add_blocklist(ips)
    present = ips[RECONCILE_MISSING:]
    # `ip route` prints host routes without /32; pfSense reports the mask.
    states = {"linux": frozenset(ip[:-3] for ip in present), "pfsense": frozenset(present)}
    import clients.linux_client
    import clients.pfsense_client
    clients.linux_client.LinuxClient = lambda *a, **k: FakeClient(states["linux"])
    clients.pfsense_client.PfSenseClient = lambda *a, **k: FakeClient(states["pfsense"])
    from services.reconciliation_engine import ReconciliationEngine
    return [("run", ReconciliationEngine(env.db_path).run_reconciliation),
            ("dispatch", env.dispatch)]


def cleanup(env):
    env.add_devices()
    env.sql("INSERT INTO audit_log (timestamp, event_type, action) "
            "VALUES ('2000-01-01 00:00:00', 'push', 'push add completed')", [()] * AUDIT_ROWS)
    payload = json.dumps(make_ips(CHUNK))
    env.sql("INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses, status, "
            "created_at, completed_at) VALUES ('old', ?, 'add', ?, 'completed', "
            "'2000-01-01 00:00:00', '2000-01-01 00:00:00')",
            [(1 + i % len(DEVICES), payload) for i in range(QUEUE_ROWS)])

    def run():
        env.rules.cleanup_audit_log(env.db_path)

    return [("run", run)]


WORKLOADS = {f.__name__: f for f in
             (block, unblock, onboarding, feed_sync, reconciliation, cleanup)}


# ---------------------------------------------------------------- runners

def run_child(name, root, result_path):
    """Run one workload, rewriting result_path as it goes."""
    sys.dont_write_bytecode = True
    refuse_network()
    errors = ErrorLog()
    logging.getLogger().addHandler(errors)
    logging.getLogger().setLevel(logging.ERROR)

    report = {"phases": {}}
    write_lock = threading.Lock()
    current = {}

    def save():
        with write_lock:
            if current:
                report["phases"][current["name"]] = dict(
                    status="running", seconds=round(time.monotonic() - current["start"], 1),
                    **counters.snapshot())
            temp = result_path + ".tmp"
            with open(temp, "w", encoding="utf-8") as handle:
                json.dump(report, handle)
            try:
                os.replace(temp, result_path)
            except PermissionError:
                pass  # reader has the file open; the next save replaces it

    def heartbeat():
        while True:
            time.sleep(1)
            save()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        env = Env(root, os.path.join(folder, "bench.db"))
        phases = all_workloads()[name](env)
        report["planned_phases"] = [phase for phase, _ in phases]
        report["setup_done"] = True
        save()
        sqlite3.connect = _counting_connect
        threading.Thread(target=heartbeat, daemon=True).start()
        for phase, action in phases:
            counters.reset()
            errors.count, errors.samples = 0, []
            current.update(name=phase, start=time.monotonic())
            env.measured = {}
            entry = {"status": "ok"}
            try:
                action()
            except Exception as exc:
                entry = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:300]}
            entry["seconds"] = round(time.monotonic() - current["start"], 1)
            entry.update(counters.snapshot())
            if env.measured:
                entry["measured"] = env.measured
            if errors.count:
                entry["logged_errors"] = errors.count
                entry["logged_error_samples"] = list(errors.samples)
            entry["state_after"] = env.outcome()
            with write_lock:
                current.clear()
                report["phases"][phase] = entry
            save()


def all_workloads():
    """The Reference_Scale workloads, then those of the current version only."""
    sys.modules.setdefault("benchmark_engine", sys.modules[__name__])  # one set of counters
    import benchmark_scale
    return {**WORKLOADS, **benchmark_scale.WORKLOADS}


def run_workload(name, root, time_limit):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        result_path = os.path.join(folder, "result.json")
        command = [sys.executable, os.path.abspath(__file__), root,
                   "--child", name, "--child-result", result_path]
        # The child's own temporary database lives inside this folder, so a
        # killed child leaves nothing behind.
        environment = dict(os.environ, TMP=folder, TEMP=folder, TMPDIR=folder)
        timed_out, code = False, None
        started = time.monotonic()
        try:
            code = subprocess.run(command, env=environment, timeout=time_limit,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE).returncode
        except subprocess.TimeoutExpired:
            timed_out = True
        report = {"phases": {}}
        if os.path.exists(result_path):
            with open(result_path, encoding="utf-8") as handle:
                report = json.load(handle)
        report["total_seconds"] = round(time.monotonic() - started, 1)
        for phase in report.pop("planned_phases", []):
            entry = report["phases"].setdefault(phase, {"status": "not_run"})
            if entry["status"] == "running":
                entry["status"] = "timed_out" if timed_out else "failed"
        report.pop("setup_done", None)
        if timed_out:
            report["status"] = "timed_out"
        elif code != 0 or any(p["status"] != "ok" for p in report["phases"].values()):
            report["status"] = "failed"
        else:
            report["status"] = "ok"
        if code not in (0, None):
            report["error"] = f"workload process exited with code {code}"
        return report


def block_growth_check(result):
    """Requirement 11.5: block SQL statements and device calls grow with chunks."""
    chunks = sum(math.ceil(IP_COUNT / min(CHUNK, CLOUD_LIMITS.get(kind, CHUNK)))
                 for kind, _ in DEVICES)
    # A fixed number of statements per chunk; per-IP work would be 1,000,000 or more
    limits = {"sql_statements": 60 * chunks + 500, "device_calls": chunks}
    phases = [result["phases"].get(name, {}) for name in ("request", "dispatch")]
    measured = {key: sum(p.get(key, 0) for p in phases) for key in limits}
    passed = all(p.get("status") == "ok" for p in phases) and all(
        measured[key] <= limits[key] for key in limits)
    return {"passed": passed, "chunks": chunks, "limits": limits, "measured": measured}


def git_commit(root):
    try:
        def git(*args):
            return subprocess.run(["git", "-C", root, *args], capture_output=True,
                                  text=True, check=True).stdout.strip()
        commit = git("rev-parse", "--short", "HEAD")
        return commit + ("+uncommitted" if git("status", "--porcelain", "--untracked-files=no") else "")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source_root", nargs="?",
                        default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--output", help="write the JSON report to this file")
    parser.add_argument("--time-limit", type=int, default=900, help="seconds per workload")
    parser.add_argument("--workload", action="append", choices=list(all_workloads()))
    parser.add_argument("--no-assert", action="store_true",
                        help="record the block growth check without failing on it")
    parser.add_argument("--child", help=argparse.SUPPRESS)
    parser.add_argument("--child-result", help=argparse.SUPPRESS)
    args = parser.parse_args()
    root = os.path.abspath(args.source_root)

    if args.child:
        run_child(args.child, root, args.child_result)
        return 0

    report = {
        "commit": git_commit(root),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "scale": {"ips": IP_COUNT, "devices": [f"{k}:{m}" if m else k for k, m in DEVICES],
                  "concurrency_limit": 1, "feed_change": FEED_CHANGE,
                  "reconcile_missing": RECONCILE_MISSING, "cleanup_audit_rows": AUDIT_ROWS,
                  "cleanup_queue_rows": QUEUE_ROWS},
        "time_limit_seconds": args.time_limit,
        "workloads": {},
    }
    # The previous version has none of what the later workloads measure
    current = os.path.exists(os.path.join(root, "services", "paging.py"))
    failed_scale = False
    for name in args.workload or (all_workloads() if current else WORKLOADS):
        print(f"running {name} ...", flush=True)
        result = run_workload(name, root, args.time_limit)
        report["workloads"][name] = result
        for phase, entry in result["phases"].items():
            print(f"  {phase}: {entry['status']} sql={entry.get('sql_statements')} "
                  f"conns={entry.get('db_connections')} calls={entry.get('device_calls')} "
                  f"seconds={entry.get('seconds')} {entry.get('error', '')}", flush=True)
        if name not in WORKLOADS:
            failed_scale = failed_scale or result["status"] != "ok"
        if args.output:  # keep finished workloads if the run is interrupted
            with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
                json.dump(report, handle, indent=2)
                handle.write("\n")

    failed_check = False
    if "block" in report["workloads"]:
        check = block_growth_check(report["workloads"]["block"])
        report["block_growth_check"] = check
        failed_check = not check["passed"]
        print(f"block growth check: {check}")
        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
                json.dump(report, handle, indent=2)
                handle.write("\n")
    return 1 if (failed_check or failed_scale) and not args.no_assert else 0


if __name__ == "__main__":
    sys.exit(main())

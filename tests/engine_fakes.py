"""Shared fakes and helpers for the engine tests.

Typical use::

    db_path = make_db(tmp_path, monkeypatch)
    fleet = FakeFleet().install(monkeypatch)
    device_id = add_device(db_path)
    fleet.device(device_id).fail_ips["203.0.113.5/32"] = "rejected"

No fake opens a network connection.
"""

import threading

from clients.base_client import BaseDeviceClient
from config import Config
from database import get_db, init_db
from services import push_orchestrator, stored_secrets

# How long a held device call waits before it fails, so a test cannot hang
HOLD_TIMEOUT = 10


class FakeDevice:
    """State and injected behaviour of one device, kept across client instances."""

    def __init__(self):
        self.present = set()      # IPs currently blocked on the device
        self.calls = []           # (action, [ips]) in call order, including failed calls
        self.fail_ips = {}        # ip -> error text; these IPs are reported as failed
        self.healthy = True
        self.entered = threading.Event()  # set when a bulk call starts
        self._errors = []
        self._gate = threading.Event()
        self._gate.set()

    def raise_next(self, error, times=1):
        """Make the next *times* bulk calls raise *error* without changing state."""
        self._errors.extend([error] * times)

    def hold(self):
        """Block bulk calls until ``release``; wait on ``entered`` to see one arrive."""
        self.entered.clear()
        self._gate.clear()

    def release(self):
        self._gate.set()

    def apply(self, action, ips):
        ips = list(ips)
        self.calls.append((action, ips))
        self.entered.set()
        if not self._gate.wait(HOLD_TIMEOUT):
            raise TimeoutError("fake device call was never released")
        if self._errors:
            raise self._errors.pop(0)

        result = {"success": [], "failed": [], "skipped": []}
        for ip in ips:
            if ip in self.fail_ips:
                result["failed"].append({"ip": ip, "error": self.fail_ips[ip]})
            elif (ip in self.present) == (action == "add"):
                result["skipped"].append(ip)
            else:
                (self.present.add if action == "add" else self.present.discard)(ip)
                result["success"].append(ip)
        return result


class FakeDeviceClient(BaseDeviceClient):
    def __init__(self, device: FakeDevice):
        self.device = device

    def add_rules_bulk(self, ip_addresses):
        return self.device.apply("add", ip_addresses)

    def remove_rules_bulk(self, ip_addresses):
        return self.device.apply("remove", ip_addresses)

    def check_health(self):
        return self.device.healthy


class FakeFleet:
    """One ``FakeDevice`` per device id, plugged into the orchestrator's client registry."""

    def __init__(self):
        self._devices = {}
        self._lock = threading.Lock()

    def device(self, device_id) -> FakeDevice:
        with self._lock:
            return self._devices.setdefault(device_id, FakeDevice())

    def client(self, device: dict) -> FakeDeviceClient:
        return FakeDeviceClient(self.device(device["id"]))

    def install(self, monkeypatch):
        """Replace the factory of every device type, so no real client is built."""
        for device_type in list(push_orchestrator.CLIENT_REGISTRY):
            monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, device_type, self.client)
        return self


def make_db(tmp_path, monkeypatch) -> str:
    """Create a temporary database and make it the configured one."""
    path = str(tmp_path / "engine.db")
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    init_db(path)
    return path


def add_device(db_path, device_type="linux", **columns) -> int:
    """Insert a managed device and return its id. Extra keywords set columns."""
    values = {
        "hostname": "device.invalid",
        "device_type": device_type,
        "block_method": "null_route",
        "status": "online",
        **columns,
    }
    with get_db(db_path) as conn:
        cursor = conn.execute(
            f"INSERT INTO managed_devices ({', '.join(values)}) "
            f"VALUES ({', '.join('?' for _ in values)})",
            list(values.values()),
        )
        device_id = cursor.lastrowid
        # Credentials are stored as the application stores them
        secrets = {c: v for c, v in values.items() if c in stored_secrets.DEVICE_LABELS}
        if secrets:
            sealed = stored_secrets.seal_device(secrets, device_id, device_type, db_path)
            conn.execute(
                f"UPDATE managed_devices SET {', '.join(f'{c} = ?' for c in sealed)} "
                "WHERE id = ?", [*sealed.values(), device_id])
        return device_id


def set_web_password(db_path, password, device_id=None):
    """Give one pfSense device, or every one, the login *password*."""
    with get_db(db_path) as conn:
        ids = [device_id] if device_id else [row["id"] for row in conn.execute(
            "SELECT id FROM managed_devices WHERE device_type = 'pfsense'")]
        for each in ids:
            sealed = stored_secrets.seal_device(
                {"web_password": password}, each, "pfsense", db_path)["web_password"]
            conn.execute("UPDATE managed_devices SET web_username = 'admin', web_password = ? "
                         "WHERE id = ?", (sealed, each))


def query(db_path, sql, params=()):
    """Run a read query and return the rows as dicts."""
    with get_db(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]

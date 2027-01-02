"""The behaviour every vendor module has to show against a simulated device.

A vendor test subclasses ``VendorConformance``, names its ``device_type`` and
returns a ``SimulatedDevice`` from ``make_device``. See clients/vendors/README.md
and test_vendor_registry.py for an example. No test talks to a real device.
"""

import json
import re
import sys
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
import requests
from hypothesis import HealthCheck, given
from hypothesis import settings as limits
from hypothesis import strategies as st

from clients import vendors
from clients.errors import DeviceError
from clients.vendors._client import network
from config import Config
from database import init_db
from services import vendor_devices

# Ways a request can go wrong. "lost" applies the change and then loses the reply
MODES = ("rejected", "silent", "dropped", "garbled", "lost")
V4 = ["192.0.2.1", "192.0.2.10", "192.0.2.100", "198.51.100.0/24", "203.0.113.7"]
V6 = ["2001:db8::1", "2001:db8::10", "2001:db8:1::/64"]
# Every vendor's test class inherits the same property tests, each with a database
# and simulated device of its own
SHARED = [HealthCheck.function_scoped_fixture, HealthCheck.differing_executors]


class SimulatedDevice:
    """What the harness needs of a fake device.

    It must start with entries of other people, some naming addresses of
    ``V4``, so that ownership is tested. Use this class directly for an SDK
    (patch the SDK object in ``install``), or ``HttpDevice`` for HTTP.
    """

    writes = 0  # change requests received, including failed ones
    _fault = None

    def install(self, monkeypatch):
        """Replace the transport, so that the real client talks to this object."""
        raise NotImplementedError

    def managed(self) -> set:
        """The addresses the application's object or routes hold *in force*."""
        raise NotImplementedError

    def staged(self) -> set:
        """As ``managed``, including changes a deploy step has not applied yet."""
        return self.managed()

    def unrelated(self):
        """A comparable snapshot of everything the application did not create."""
        raise NotImplementedError

    def fail(self, mode, on="write", after=0):
        """Fail requests in *mode*, once *after* matching ones have worked.

        *on* is ``write``, ``read``, ``deploy`` or ``auth`` (every request is
        refused as a bad login).
        """
        self._fault = SimpleNamespace(mode=mode, on=on, after=after)

    def heal(self):
        self._fault = None

    def fault_for(self, *kinds):
        """The mode to apply to a request of these kinds, or None."""
        fault = self._fault
        if not fault or (fault.on != "auth" and fault.on not in kinds):
            return None
        if fault.after:
            fault.after -= 1
            return None
        return "unauthorized" if fault.on == "auth" else fault.mode


class HttpDevice(SimulatedDevice):
    """A fake HTTP API: implement ``handle``; faults are applied here.

    ``verified`` records the certificate verification of every request.
    """

    def handle(self, request):
        """Return ``(status, body)``; a dict or list body is sent as JSON.

        *request* has ``method``, ``path``, ``query`` (dict of lists),
        ``headers``, ``body`` (str) and ``json`` (parsed body or None).
        """
        raise NotImplementedError

    def is_write(self, request) -> bool:
        """Override if, say, the login is a POST."""
        return request.method not in ("GET", "HEAD", "OPTIONS")

    def is_deploy(self, request) -> bool:
        return False

    def install(self, monkeypatch):
        self.verified = []

        def send(adapter, prepared, **kwargs):
            self.verified.append(kwargs.get("verify"))
            return self._respond(prepared)

        monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)

    def _respond(self, prepared):
        parts = urlsplit(prepared.url)
        body = prepared.body or ""
        body = body.decode() if isinstance(body, bytes) else body
        try:
            parsed = json.loads(body) if body else None
        except ValueError:
            parsed = None
        request = SimpleNamespace(
            method=prepared.method, path=unquote(parts.path), query=parse_qs(parts.query),
            headers=prepared.headers, body=body, json=parsed, url=prepared.url)
        write = self.is_write(request)
        self.writes += write
        kinds = ["write" if write else "read"]
        if self.is_deploy(request):
            kinds.append("deploy")
        mode = self.fault_for(*kinds)
        if mode == "unauthorized":
            return _response(prepared, 401, {"error": "unauthorized"})
        if mode == "rejected":
            return _response(prepared, 400, {"error": "refused"})
        if mode == "silent":
            raise requests.exceptions.ReadTimeout("no reply")
        if mode == "dropped":
            raise requests.exceptions.ConnectionError("connection reset")
        if mode == "garbled":
            return _response(prepared, 200, '<html><body>{"result": ')
        status, reply = self.handle(request)
        if mode == "lost":
            raise requests.exceptions.ConnectionError("connection reset")
        return _response(prepared, status, reply)


def _response(prepared, status, body):
    response = requests.Response()
    response.status_code = status
    response._content = (body if isinstance(body, str) else json.dumps(body)).encode()
    response.url = prepared.url
    response.request = prepared
    return response


def _run(client, action, ips):
    """``(confirmed, error)``; checks that every address got an outcome."""
    call = client.add_rules_bulk if action == "add" else client.remove_rules_bulk
    try:
        result = call(list(ips))
    except DeviceError as error:
        return {network(ip) for ip in [*error.success, *error.skipped]}, error
    confirmed = [*result.get("success", []), *result.get("skipped", [])]
    failed = [f["ip"] if isinstance(f, dict) else f for f in result.get("failed", [])]
    assert sorted([*confirmed, *failed]) == sorted(ips), \
        f"every address needs exactly one outcome: {result}"
    return {network(ip) for ip in confirmed}, None


class VendorConformance:
    """Subclasses set the attributes and ``make_device``. Keep the name ``Test*``."""

    device_type = None
    settings = {}  # values of the non-secret fields
    secrets = {}  # values of the secret fields; make each one recognisable
    extra = {}  # other form values, such as hostname or group_name

    def make_device(self, spec, block_method) -> SimulatedDevice:
        raise NotImplementedError

    @pytest.fixture
    def vendor_registered(self):
        """Overridden only by a vendor that is not shipped."""

    @pytest.fixture(autouse=True)
    def _database(self, vendor_registered, tmp_path, monkeypatch):
        self.db_path = str(tmp_path / "vendor.db")
        monkeypatch.setattr(Config, "DATABASE_PATH", self.db_path)
        init_db(self.db_path)

    @property
    def spec(self):
        assert self.device_type not in vendors.LOAD_ERRORS, vendors.LOAD_ERRORS
        return vendors.get(self.device_type)

    @property
    def pool(self):
        return V4 + (V6 if self.spec.ipv6 else [])

    def row(self, method, **overrides):
        """The device row as a client gets it, with its secrets in clear."""
        data = {"hostname": "sim.invalid", "friendly_name": "sim", "block_method": method,
                **self.settings, **self.secrets, **self.extra}
        if self.spec.deploy:
            data["auto_deploy"] = True
        data.update(overrides)
        return {"id": 1, **vendor_devices.columns(self.spec, data, self.db_path)}

    def client(self, method, **overrides):
        return vendor_devices.build_client(self.spec, self.row(method, **overrides))

    def devices(self):
        """``(block_method, device, monkeypatch context)`` per block method."""
        for method in self.spec.block_methods:
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr("time.sleep", lambda seconds: None)
                device = self.make_device(self.spec, method.value)
                device.install(patch)
                yield method.value, device

    def test_the_spec_is_documented(self):
        spec = self.spec
        assert spec is not None and spec.stage == "Alpha"
        doc = sys.modules[spec.create_client.__module__].__doc__ or ""
        assert re.search(r"Checked: \d{4}-\d{2}-\d{2}", doc), "record when the docs were checked"
        assert all(url in doc for url in spec.doc_sources), "list every source in the docstring"

    def test_add_and_remove_are_idempotent(self):
        for method, device in self.devices():
            before = device.unrelated()
            wanted = {network(ip) for ip in self.pool}
            for _ in range(2):
                confirmed, error = _run(self.client(method), "add", self.pool)
                assert (confirmed, error) == (wanted, None), error
                assert device.managed() == wanted
            for _ in range(2):
                confirmed, error = _run(self.client(method), "remove", self.pool)
                assert (confirmed, error) == (wanted, None), error
                assert device.managed() == set()
            assert device.unrelated() == before

    @limits(max_examples=25, deadline=None,
              suppress_health_check=SHARED)
    @given(data=st.data())
    def test_property_1_idempotence_and_ownership(self, data):
        """Property 1: Client idempotence and ownership.

        **Validates: Requirements 2.1, 2.4**
        """
        steps = data.draw(st.lists(st.tuples(
            st.sampled_from(["add", "remove"]),
            st.lists(st.sampled_from(self.pool), min_size=1, unique=True)),
            min_size=1, max_size=5))
        for method, device in self.devices():
            before, expected = device.unrelated(), set()
            for action, ips in steps:
                _, error = _run(self.client(method), action, ips)
                assert error is None, error
                changed = {network(ip) for ip in ips}
                expected = expected | changed if action == "add" else expected - changed
                assert device.managed() == expected
                assert device.unrelated() == before

    @limits(max_examples=50, deadline=None,
              suppress_health_check=SHARED)
    @given(data=st.data(), action=st.sampled_from(["add", "remove"]),
           mode=st.sampled_from(MODES), after=st.integers(0, 4))
    def test_property_2_confirmed_changes(self, data, action, mode, after):
        """Property 2: Confirmed changes.

        **Validates: Requirements 2.2, 2.3**
        """
        ips = data.draw(st.lists(st.sampled_from(self.pool), min_size=1, max_size=4, unique=True))
        wanted = {network(ip) for ip in ips}
        for method, device in self.devices():
            before = device.unrelated()
            if action == "remove":
                assert _run(self.client(method), "add", ips)[1] is None
            device.fail(mode, "write", after)
            confirmed, _ = _run(self.client(method), action, ips)
            now = device.managed()
            if action == "add":
                assert confirmed <= now, "reported as applied but not on the device"
            else:
                assert not confirmed & now, "reported as removed but still there"

            assert device.unrelated() == before
            device.heal()  # a retry converges
            assert _run(self.client(method), action, ips) == (wanted, None)
            assert device.managed() == (wanted if action == "add" else set())

    @pytest.mark.parametrize("mode", [m for m in MODES if m != "lost"])
    def test_a_failed_read_writes_nothing(self, mode):
        for method, device in self.devices():
            for action in ("add", "remove"):
                device.fail(mode, "read")
                device.writes = 0
                confirmed, error = _run(self.client(method), action, self.pool[:2])
                assert device.writes == 0 and not confirmed, error

    def test_probe_tells_failures_apart(self):
        for method, device in self.devices():
            assert self.client(method).probe()[:2] == (True, None)
            device.fail("rejected", "auth")
            assert self.client(method).probe()[:2] == (True, "auth")
            device.fail("dropped", "read")
            device.fail("dropped", "auth")
            assert self.client(method).probe().kind is not None
            assert device.writes == 0

    def test_errors_do_not_carry_secrets(self):
        for method, device in self.devices():
            for on in ("auth", "read", "write"):
                device.fail("rejected", on)
                client = self.client(method)
                try:
                    result = client.add_rules_bulk(self.pool[:1])
                except DeviceError as error:
                    result = str(error)
                text = f"{result} {client.probe().message} {client.connection!r}"
                assert not [s for s in self.secrets.values() if str(s) in text]

    def test_certificates_are_verified_unless_turned_off(self):
        for method, device in self.devices():
            if not isinstance(device, HttpDevice):
                return
            self.client(method).add_rules_bulk(self.pool[:1])
            assert device.verified and all(v is True for v in device.verified)
            if self.spec.tls_optional:
                device.verified.clear()
                self.client(method, verify_identity=False).add_rules_bulk(self.pool[:1])
                assert device.verified and not any(device.verified)

    def test_unsupported_ipv6_is_reported(self):
        if self.spec.ipv6:
            pytest.skip("IPv6 is covered by the other tests")
        for method, device in self.devices():
            confirmed, _ = _run(self.client(method), "add", V6[:1])
            assert not confirmed and device.managed() == set()

    def test_reconciliation_and_rename_support(self):
        for method, device in self.devices():
            client = self.client(method)
            client.add_rules_bulk(self.pool)
            if self.spec.supports_reconcile:
                assert {network(e) for e in client.list_entries()} == device.managed()
                device.fail("garbled", "read")
                with pytest.raises(DeviceError):
                    self.client(method).list_entries()
            if self.spec.supports_rename and self.spec.uses_object(method):
                assert client.object_exists() and callable(client.remove_object)

    def test_deploy_step(self):
        """**Validates: Requirements 1.4, 1.5**"""
        if not self.spec.deploy:
            pytest.skip("no deploy step")
        wanted = {network(ip) for ip in self.pool}
        for method, device in self.devices():
            if self.spec.deploy.affects_unrelated:
                result = self.client(method, auto_deploy=False).add_rules_bulk(self.pool)
                assert device.managed() == set() and device.staged() == wanted
                assert all(result["notes"][ip].startswith("staged: ") for ip in self.pool)
            device.fail("rejected", "deploy")
            confirmed, error = _run(self.client(method), "add", self.pool)
            assert not confirmed, f"confirmed although the deploy step failed: {error}"
            device.heal()
            assert _run(self.client(method), "add", self.pool) == (wanted, None)
            assert device.managed() == wanted

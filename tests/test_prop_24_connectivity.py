"""Property 24: Connectivity classification, for every device client.

A probe or bulk call answers ``unreachable`` exactly when the injected error is
a connection failure. Login, certificate, command and HTTP status errors, and
timeouts after the connection was made, count as reaching the device.

Only the transport (paramiko, requests, the cloud SDK clients) is faked.

**Validates: Requirements 14.6, 12.10**
"""

import errno
import socket
import threading
import time

import oci_stub  # noqa: F401  (must come before the OCI client import)
import oci
import paramiko
import pytest
import requests
from azure.core import exceptions as azure_errors
from botocore import exceptions as boto_errors
from google.api_core import exceptions as gcp_errors
from google.auth import exceptions as auth_errors
from hypothesis import given, settings
from hypothesis import strategies as st
from paramiko.ssh_exception import IncompatiblePeer, NoValidConnectionsError

from clients.errors import DeviceError
from fake_routes import FakePfSense
from test_client_errors_cloud import aws, aws_error, azure, azure_error, gcp
from test_client_errors_http import CLIENTS as HTTP_CLIENTS
from test_client_errors_http import LOGIN_PAGE, Response
from test_client_errors_ssh import CLIENTS as SSH_CLIENTS
from test_client_errors_ssh import Shell
from test_client_oci import FakeVirtualNetwork
from test_client_oci import client as oci_client
from test_client_pfsense import FakeAliases

OPERATIONS = ("probe", "add_rules_bulk", "remove_rules_bulk")

ip_lists = st.lists(st.integers(1, 254).map(lambda n: f"192.0.2.{n}/32"),
                    min_size=1, max_size=3, unique=True)


def check(client, operation, ips, connection_failure, fault_fired):
    """Run *operation* and compare its classification with the injected fault."""
    if operation == "probe":
        probe = client.probe()
        assert fault_fired()
        assert (probe.kind == "unreachable", probe.reachable) == (
            connection_failure, not connection_failure), probe
        return
    try:
        result = getattr(client, operation)(ips)
    except DeviceError as e:
        assert fault_fired()
        assert (e.kind == "unreachable") == connection_failure, (e.kind, str(e))
    else:
        assert fault_fired()
        # A lost connection must not pass as a result, per IP or otherwise
        assert not connection_failure, result


# --- SSH ---

# (error, is a connection failure) while the session is being opened
SSH_CONNECT = [
    (ConnectionRefusedError("refused"), True),
    (ConnectionResetError("reset"), True),
    (socket.timeout("timed out"), True),
    (socket.gaierror("name not known"), True),
    (OSError(errno.EHOSTUNREACH, "no route to host"), True),
    (OSError(errno.ENETUNREACH, "network is unreachable"), True),
    (NoValidConnectionsError({("192.0.2.9", 22): OSError("no route")}), True),
    (paramiko.SSHException("Error reading SSH protocol banner"), True),
    (EOFError(), True),
    (paramiko.AuthenticationException("Authentication failed."), False),
    (paramiko.BadAuthenticationType("Bad authentication type", ["publickey"]), False),
    (paramiko.PasswordRequiredException("Private key file is encrypted"), False),
    (paramiko.AuthenticationException("Authentication timeout."), False),
    (paramiko.BadHostKeyException("h", paramiko.ECDSAKey.generate(),
                                  paramiko.ECDSAKey.generate()), False),
    (IncompatiblePeer("no acceptable kex algorithm"), False),
    (paramiko.SSHException("No authentication methods available"), False),
]
# (error, is a connection failure) once logged in; None is a closed channel
SSH_SESSION = [
    (None, True),
    (ConnectionResetError("reset"), True),
    (BrokenPipeError("broken pipe"), True),
    (OSError("Socket is closed"), True),
    (EOFError(), True),
    (paramiko.SSHException("SSH session not active"), True),
    (socket.timeout("timed out"), False),
    (paramiko.SSHException("Timeout opening channel."), False),
    (paramiko.SSHException("Channel open refused"), False),
]
# Command error text, including wording that looks like a network failure
REJECTIONS = ["% Invalid input detected", "error: syntax error", "Commit failed",
              "RTNETLINK answers: Network is unreachable",
              "% Connection refused by remote host", "% Access denied"]


@st.composite
def ssh_cases(draw):
    name = draw(st.sampled_from(sorted(SSH_CLIENTS)))
    operation = draw(st.sampled_from(OPERATIONS))
    stages = ["connect"]
    # The Linux probe only logs in; the other probes also open a shell
    if name != "linux" or operation != "probe":
        stages.append("open")
    if operation != "probe":
        stages.append("reply")
        if name != "linux":
            stages.append("command")
    stage = draw(st.sampled_from(stages))
    if stage == "reply":
        fault, connection = draw(st.sampled_from(REJECTIONS)), False
    else:
        errors = SSH_CONNECT if stage == "connect" else SSH_SESSION
        if stage == "open" or name == "linux" and stage != "connect":
            errors = [e for e in errors if e[0] is not None]
        fault, connection = draw(st.sampled_from(errors))
    # Every shell client sends at least this many commands per bulk call
    send_number = draw(st.integers(0, 2))
    return name, operation, stage, fault, connection, send_number, draw(ip_lists)


def fake_ssh(stage, fault, send_number, fired):
    """A paramiko.SSHClient class that fails at *stage* with *fault*."""

    class FaultyShell(Shell):
        sends = 0

        def __init__(self):
            # FortiOS answers a read before anything is changed
            super().__init__(replies={"show firewall": "entry is not found in table"})

        def send(self, data):
            number, self.sends = self.sends, self.sends + 1
            if stage == "command" and number == send_number:
                fired.append(True)
                if fault is None:
                    self.closed, self.output = True, b""
                    return
                raise fault
            if stage == "reply":
                fired.append(True)
                self.output = f"{fault}\ndevice# ".encode()
                return
            super().send(data)

    class Stream:
        channel = property(lambda self: self)
        status_event = threading.Event()
        status_event.set()

        def __init__(self, text=""):
            self.text = text

        def read(self):
            return self.text.encode()

        def recv_exit_status(self):
            return 1

    class Client:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, *args, **kwargs):
            if stage == "connect":
                fired.append(True)
                raise fault

        def invoke_shell(self):
            if stage == "open":
                fired.append(True)
                raise fault
            return FaultyShell()

        def exec_command(self, command, **kwargs):  # Linux only
            fired.append(True)
            if stage == "open":
                raise fault
            return None, Stream(), Stream(fault)

        def close(self):
            pass

    return Client


# Feature: engine-scale-review, Property 24: Connectivity classification
@settings(max_examples=600, deadline=None)
@given(ssh_cases())
def test_prop_24_ssh_classification(case):
    """**Validates: Requirements 14.6, 12.10**"""
    name, operation, stage, fault, connection, send_number, ips = case
    fired = []
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(paramiko, "SSHClient",
                            fake_ssh(stage, fault, send_number, fired))
        monkeypatch.setattr(time, "sleep", lambda seconds: None)
        check(SSH_CLIENTS[name](), operation, ips, connection, lambda: bool(fired))


# --- HTTP ---

exceptions = requests.exceptions
HTTP_ERRORS = [
    (exceptions.ConnectionError("refused"), True),
    (exceptions.ConnectTimeout("no answer"), True),
    (exceptions.ProxyError("proxy refused"), True),
    (exceptions.ChunkedEncodingError("connection broken"), True),
    (exceptions.SSLError("certificate verify failed"), False),
    (exceptions.ReadTimeout("slow"), False),
    (exceptions.TooManyRedirects("loop"), False),
    (exceptions.ContentDecodingError("bad encoding"), False),
]
STATUSES = (400, 401, 403, 404, 409, 429, 500, 502, 503, 504)

http_faults = st.one_of(
    st.sampled_from(HTTP_ERRORS),
    st.sampled_from(STATUSES).map(lambda s: (s, False)),
    st.just(("login page", False)),
)


class Fault:
    """Fails every request from the *first* one on."""

    def __init__(self, fault, first):
        self.fault, self.first, self.requests, self.fired = fault, first, 0, False

    def __call__(self, send):
        number, self.requests = self.requests, self.requests + 1
        if number < self.first:
            return send()
        self.fired = True
        if isinstance(self.fault, Exception):
            raise self.fault
        if self.fault == "login page":
            return Response(text=LOGIN_PAGE)
        return Response(self.fault, {"message": "Network is unreachable"}, "error")


def install_http(monkeypatch, name, fault):
    """Build client *name* over a fake device with *fault* on its transport."""
    if name.startswith("pfsense"):
        device = FakePfSense() if name == "pfsense" else FakeAliases()
        client = device.install(monkeypatch)
        base = requests.Session  # the fake device's session

        class Session(base):
            def get(self, url, **kwargs):
                return fault(lambda: base.get(self, url, **kwargs))

            def post(self, url, data, **kwargs):
                return fault(lambda: base.post(self, url, data=data, **kwargs))

        monkeypatch.setattr(requests, "Session", Session)
        return client

    # A healthy reply in each vendor's shape: UniFi confirms with meta.rc,
    # FortiOS with status, and a named FortiOS object is one result
    body = {"sid": "s", "uid": "u", "task-id": "t", "meta": {"rc": "ok"},
            "status": "success", "data": [], "results": [{"member": []}]}

    def send(*args, **kwargs):
        return fault(lambda: Response(body=body))

    class Session:
        verify = True

    for method in ("get", "post", "put", "delete"):
        monkeypatch.setattr(requests, method, send)
        setattr(Session, method, staticmethod(send))
    monkeypatch.setattr(requests, "Session", Session)
    return HTTP_CLIENTS[name]()


# Feature: engine-scale-review, Property 24: Connectivity classification
@settings(max_examples=600, deadline=None)
@given(st.sampled_from(sorted(HTTP_CLIENTS)), st.sampled_from(OPERATIONS),
       http_faults, st.integers(0, 3), ip_lists)
def test_prop_24_http_classification(name, operation, injected, first, ips):
    """**Validates: Requirements 14.6, 12.10**"""
    error, connection = injected
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(time, "sleep", lambda seconds: None)
        # A probe is classified by its first answer. Later requests of a bulk
        # call may be ignored clean-up (logout), so only connection failures and
        # answers that matter are checked from wherever they start.
        fault = Fault(error, 0 if operation == "probe" else first)
        client = install_http(monkeypatch, name, fault)
        if operation == "probe":
            if isinstance(error, int) or error == "login page":
                probe = client.probe()
                assert probe.reachable and probe.kind != "unreachable", probe
            else:
                check(client, operation, ips, connection, lambda: fault.fired)
            return
        try:
            result = getattr(client, operation)(ips)
        except DeviceError as e:
            assert fault.fired
            assert (e.kind == "unreachable") == connection, (e.kind, str(e))
        else:
            # Short calls end before request *first*; a Check Point logout
            # failure after the publish leaves the result valid
            logout_only = name == "checkpoint" and fault.requests == first + 1 and first > 0
            assert not (connection and fault.fired) or logout_only, result


# --- Cloud ---


def wrapped(outer, inner, **kwargs):
    """An SDK error raised from the transport error it wraps."""
    error = outer(inner, **kwargs)
    error.__cause__ = inner
    return error


def token_error(inner):
    """What azure-identity raises when the token request fails with *inner*."""
    error = azure_errors.ClientAuthenticationError("token request failed")
    error.__cause__ = inner
    return error


def azure_ssl_error():
    """How azure-core reports a certificate failure."""
    return azure_errors.ServiceRequestError(
        "certificate verify failed", error=exceptions.SSLError("why"))


CLOUD_ERRORS = {
    "aws": [
        (boto_errors.EndpointConnectionError(endpoint_url="x"), True),
        (boto_errors.ConnectTimeoutError(endpoint_url="x"), True),
        (boto_errors.ConnectionClosedError(endpoint_url="x"), True),
        (boto_errors.ProxyConnectionError(proxy_url="x"), True),
        (boto_errors.ReadTimeoutError(endpoint_url="x"), False),
        (boto_errors.SSLError(endpoint_url="x", error="why"), False),
        (boto_errors.NoCredentialsError(), False),
        (aws_error("UnrecognizedClientException"), False),
        (aws_error("AccessDeniedException"), False),
        (aws_error("WAFNonexistentItemException"), False),
        (aws_error("WAFInvalidParameterException"), False),
        (aws_error("WAFLimitsExceededException"), False),
        (aws_error("Throttling"), False),
        (aws_error("WAFInternalErrorException", 500), False),
    ],
    "azure": [
        (azure_errors.ServiceRequestError("refused"), True),
        (azure_errors.ServiceRequestTimeoutError("slow"), True),
        (azure_errors.ServiceResponseError("reset"), True),
        (token_error(azure_errors.ServiceRequestError("dns")), True),
        (azure_errors.ServiceResponseTimeoutError("slow"), False),
        (azure_ssl_error(), False),
        (token_error(azure_ssl_error()), False),
        (azure_errors.ClientAuthenticationError("why"), False),
        *[(azure_error(s), False) for s in STATUSES],
    ],
    "gcp": [
        (exceptions.ConnectionError("refused"), True),
        (exceptions.ConnectTimeout("slow"), True),
        (ConnectionResetError("reset"), True),
        (auth_errors.TransportError("dns"), True),
        # google-auth wraps every requests error of a token request like this
        (wrapped(auth_errors.TransportError, exceptions.ConnectionError("refused")), True),
        (wrapped(auth_errors.TransportError, exceptions.ConnectTimeout("slow")), True),
        (wrapped(auth_errors.TransportError, exceptions.SSLError("why")), False),
        (wrapped(auth_errors.TransportError, exceptions.ReadTimeout("slow")), False),
        (exceptions.ReadTimeout("slow"), False),
        (exceptions.SSLError("why"), False),
        (auth_errors.RefreshError("invalid_grant"), False),
        *[(gcp_errors.from_http_status(s, "why"), False) for s in STATUSES],
    ],
    "oci": [
        (oci.exceptions.ConnectTimeout("slow"), True),
        (oci.exceptions.RequestException(exceptions.ConnectionError("refused")), True),
        (oci.exceptions.RequestException(exceptions.SSLError("why")), False),
        (oci.exceptions.RequestException(exceptions.ReadTimeout("slow")), False),
        (oci.exceptions.ClientError("bad key"), False),
        *[(oci.exceptions.ServiceError(s, "Code", {}, "why"), False) for s in STATUSES],
    ],
}


@st.composite
def cloud_cases(draw):
    name = draw(st.sampled_from(sorted(CLOUD_ERRORS)))
    # An OCI add is refused without calling the API
    operation = draw(st.sampled_from(
        ("probe", "remove_rules_bulk") if name == "oci" else OPERATIONS))
    stage = "read" if operation == "probe" else draw(st.sampled_from(("read", "write")))
    error, connection = draw(st.sampled_from(CLOUD_ERRORS[name]))
    return name, operation, stage, error, connection, draw(ip_lists)


# Feature: engine-scale-review, Property 24: Connectivity classification
@settings(max_examples=600, deadline=None)
@given(cloud_cases())
def test_prop_24_cloud_classification(case):
    """**Validates: Requirements 14.6, 12.10**"""
    name, operation, stage, error, connection, ips = case
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(time, "sleep", lambda seconds: None)
        if name == "oci":
            fake = FakeVirtualNetwork()
            # The fake holds a rule for each of its own addresses
            ips = ["192.0.2.1/32", "192.0.2.2/32"]
            monkeypatch.setattr(oci.core, "VirtualNetworkClient", lambda config: fake)
            client = oci_client()
            method = "remove" if stage == "write" else "get" if operation == "probe" else "list"
            fake.errors[method] = error
            fired = lambda: method in fake.calls
        else:
            client, fake = {"aws": aws, "azure": azure, "gcp": gcp}[name]()
            if operation == "remove_rules_bulk" and stage == "write":
                # A write only happens if there is something to remove
                if name == "aws":
                    fake.addresses = list(ips)
                else:
                    fake.rules = [type("Rule", (), {"name": client.rule_name_for_ip(ip),
                                                    "priority": 100 + i,
                                                    # Azure and GCP source fields
                                                    "source_address_prefix": ip,
                                                    "source_ranges": [ip]})()
                                  for i, ip in enumerate(ips)]
            fired_calls = []
            call = fake.call

            def record(method):
                if method in fake.errors:
                    fired_calls.append(method)
                call(method)

            fake.call = record
            fake.errors["write" if stage == "write" else "list"] = error
            fired = lambda: bool(fired_calls)
        check(client, operation, ips, connection, fired)

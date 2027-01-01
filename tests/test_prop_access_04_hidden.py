"""Property 4: secrets stay hidden (Requirements 3.7, 3.8, 11.4).

Each example stores or issues every kind of secret and drives the requests that
handle them, including ones that fail. The database files, the log, the audit
log and every response are then searched. Failures are real: a local port that
hangs up and a local OIDC provider that refuses the client secret.

The two responses that issue an API key or a Honeypot_Token are not searched.
Neither is a honeypot's own configuration download, which is sent only to the
holder of the token and has to contain it.
"""
import json
import logging
import os
import socketserver
import string
import threading
from datetime import timedelta

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from clock_fake import FakeClock
from conftest import sign_in_session
from database import get_db
from oidc_fake import CLIENT_ID, Provider
from routes import sso_routes
from services import access_audit, guess_limits

TABLES = ("api_keys", "honeypot_instances", "sso_connections", "managed_devices", "audit_log")
PUBLIC_URL = "http://localhost:8000"
CSRF = {"X-CSRF-Token": "t"}
NAMES = ("client", "client_new", "web", "ssh", "sudo", "pem", "edited", "cloud_id",
         "cloud_key", "api", "elastic")


class _HangUp(socketserver.BaseRequestHandler):
    def handle(self):
        pass


@pytest.fixture(scope="module")
def dead_port():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _HangUp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def provider():
    fake = Provider()
    yield fake
    fake.close()


class _Log(logging.Handler):
    def __init__(self):
        super().__init__(logging.INFO)
        self.setFormatter(logging.Formatter("%(name)s %(message)s"))
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))  # includes any traceback


def clear_tables():
    with get_db() as conn:
        for table in TABLES:
            conn.execute(f"DELETE FROM {table}")
        conn.execute("UPDATE app_settings SET public_url = '', elastic_enabled = 0,"
                     " elastic_host = '', elastic_api_key = '' WHERE id = 1")
    guess_limits.sign_in.clear()
    guess_limits.credentials.clear()
    access_audit.clear()
    sso_routes._flow_limiter._attempts.clear()


class Browser:
    """An Admin and an anonymous caller, keeping everything they are sent."""

    def __init__(self, app):
        self.admin = app.test_client()
        with self.admin.session_transaction() as sess:
            sign_in_session(sess)
            sess["_csrf"] = "t"
        self.anonymous = app.test_client()
        self.seen = []

    def send(self, method, url, client=None, issues=False, follow=True, **kwargs):
        client = client or self.admin
        headers = {**(CSRF if client is self.admin else {}), **kwargs.pop("headers", {})}
        response = client.open(url, method=method, headers=headers,
                               follow_redirects=follow and not issues, **kwargs)
        if not issues:
            for step in (*response.history, response):
                self.seen.append(f"{method} {url} {step.status_code} {step.headers} "
                                 + step.get_data(as_text=True))
        response.close()
        return response


def _sso(web, provider, dead_port, values):
    web.send("POST", "/settings/sso/public-url", data={"public_url": PUBLIC_URL})
    form = {"preset": "generic", "name": "idp", "client_id": CLIENT_ID,
            "issuer": provider.issuer, "scopes": "openid", "group_claim": "groups",
            "client_secret": values["client"]}
    web.send("POST", "/settings/sso/connections", data={**form, "name": ""})  # refused
    web.send("POST", "/settings/sso/connections", data=form)
    with get_db() as conn:
        number = conn.execute("SELECT id FROM sso_connections").fetchone()[0]
    address = f"/settings/sso/connections/{number}"
    web.send("POST", address, data={**form, "client_secret": values["client_new"],
                                    "scopes": "email"})  # refused
    web.send("POST", address, data={**form, "client_secret": values["client_new"]})
    web.send("POST", f"{address}/enable")
    web.send("GET", f"/settings/sso?edit={number}")
    # The provider refuses this client secret at its token endpoint
    web.anonymous.get(f"/sso/{number}/start?via=public", base_url=PUBLIC_URL)
    started = web.send("GET", f"/sso/{number}/start", client=web.anonymous, follow=False,
                       base_url=PUBLIC_URL)
    assert started.headers["Location"].startswith(provider.issuer)
    code, state = provider.authorize(started.headers["Location"])
    web.send("GET", f"/sso/{number}/callback?code={code}&state={state}",
             client=web.anonymous, base_url=PUBLIC_URL)
    # An issuer that cannot be reached
    web.send("POST", address, data={**form, "issuer": f"http://127.0.0.1:{dead_port}",
                                    "client_secret": values["client_new"]})
    web.send("POST", f"{address}/enable")
    web.send("GET", f"/sso/{number}/start", client=web.anonymous, base_url=PUBLIC_URL)
    web.send("POST", f"/sso/{number}/test", headers={"Origin": PUBLIC_URL})
    web.send("GET", "/login", client=web.anonymous)


def _devices(web, dead_port, values):
    linux = {"device_type": "linux", "hostname": "127.0.0.1", "port": dead_port,
             "username": "root", "password": values["ssh"], "sudo_password": values["sudo"],
             "ssh_key": f"-----BEGIN RSA PRIVATE KEY-----\n{values['pem']}\n"
                        "-----END RSA PRIVATE KEY-----"}
    added = web.send("POST", "/devices/add-json", json=linux)
    assert added.status_code == 200, added.get_data(as_text=True)
    device = added.get_json()["device_id"]
    web.send("POST", "/devices/add-json", json=linux)  # duplicate
    web.send("POST", "/devices/add-json", json={
        "device_type": "aws_waf", "hostname": "waf", "access_key": values["cloud_id"],
        "secret_key": values["cloud_key"], "region": "eu-west-1", "ip_set_name": "blocked",
        "ip_set_scope": "REGIONAL"})
    web.send("POST", f"/devices/edit/{device}", data={"ssh_password": values["edited"],
                                                      "ssh_port": str(dead_port)})
    web.send("POST", f"/devices/test/{device}")
    web.send("POST", "/devices/validate-credentials", json=linux)
    web.send("POST", "/devices/validate-credentials", json={
        "device_type": "pfsense", "hostname": f"127.0.0.1:{dead_port}", "username": "admin",
        "password": values["web"]})
    web.send("POST", "/devices/validate-credentials", json={
        "device_type": "palo_alto", "hostname": "127.0.0.1", "api_port": dead_port,
        "connection_protocol": "https", "api_key": values["api"]})
    web.send("GET", "/devices")
    web.send("GET", "/api/devices/status")


def _forwarding(web, dead_port, values, bad_header):
    host = f"http://127.0.0.1:{dead_port}"
    form = {"elastic_enabled": "on", "elastic_host": host, "elastic_api_key": values["elastic"],
            "syslog_protocol": "udp", "syslog_facility": "local0"}
    web.send("POST", "/honeypot/settings", data={**form, "syslog_port": "x"})  # refused
    web.send("POST", "/honeypot/settings", data=form)
    web.send("POST", "/honeypot/test-elasticsearch", json={"elastic_host": host})
    # A key that cannot be sent as a header is quoted by the HTTP library's error
    web.send("POST", "/honeypot/test-elasticsearch", json={
        "elastic_host": host, "elastic_api_key": values["elastic"] + bad_header})
    web.send("GET", "/honeypot")


def _api_keys(web, clock, permissions, issued):
    web.send("POST", "/api/v1/keys", json={"name": "bad", "permissions": []})
    created = web.send("POST", "/api/v1/keys", issues=True, json={
        "name": "p4", "permissions": permissions, "lifetime_days": 1})
    assert created.status_code == 200, created.get_data(as_text=True)
    key = created.get_json()["key"]
    issued.append(key)

    def use(value):
        headers = {"X-API-Key": value}
        web.send("GET", "/api/v1/blocklist", client=web.anonymous, headers=headers)
        web.send("POST", "/api/v1/block", client=web.anonymous, headers=headers,
                 json={"ip": "not-an-ip"})
    use(key)
    use(key + "x")
    web.send("GET", "/api/v1/keys")
    web.send("GET", "/settings/api")
    clock.advance(timedelta(days=1).total_seconds())
    use(key)
    with get_db() as conn:
        number = conn.execute("SELECT id FROM api_keys").fetchone()[0]
    web.send("DELETE", f"/api/v1/keys/{number}")
    use(key)


def _honeypots(web, clock, issued):
    body = {"name": "hp", "ip_address": "192.0.2.30", "services": {"ssh": 2222},
            "lifetime_days": 1}
    registered = web.send("POST", "/honeypot/instances/add", issues=True, json=body)
    assert registered.status_code == 200, registered.get_data(as_text=True)
    first = registered.get_json()["token"]
    number = registered.get_json()["id"]
    issued.append(first)
    web.send("POST", "/honeypot/instances/add", json=body)  # duplicate

    def report(value):
        headers = {"X-Honeypot-Token": value}
        for data in (b"not json", json.dumps({"src_host": "bad", "logtype": 4002}).encode()):
            web.send("POST", "/api/v1/honeypot/alert", client=web.anonymous, headers=headers,
                     data=data, content_type="application/json")
        web.send("GET", "/api/v1/honeypot/offline/bundle", client=web.anonymous,
                 headers=headers)
    report(first)
    web.send("GET", "/api/v1/honeypot/offline/config", client=web.anonymous, issues=True,
             headers={"X-Honeypot-Token": first})
    for page in ("/honeypot", "/dashboard", f"/honeypot/instances/{number}/status"):
        web.send("GET", page)
    regenerated = web.send("POST", f"/honeypot/instances/{number}/regenerate", issues=True,
                           json={"lifetime_days": 1})
    second = regenerated.get_json()["token"]
    issued.append(second)
    report(first)
    report(second)
    clock.advance(timedelta(days=1).total_seconds())
    report(second)
    web.send("GET", "/api/v1/honeypot/offline/config", client=web.anonymous,
             headers={"X-Honeypot-Token": second})  # expired
    web.send("POST", f"/honeypot/instances/{number}/extend", json={"lifetime_days": 0})
    web.send("POST", f"/honeypot/instances/{number}/extend", json={"lifetime_days": 30})
    web.send("POST", f"/honeypot/instances/{number}/delete")


@settings(max_examples=100, deadline=None)
@given(
    # Only letters and digits, so that no escaping can hide a leaked value
    cores=st.lists(st.text(alphabet=string.ascii_letters + string.digits,
                           min_size=12, max_size=24),
                   min_size=len(NAMES), max_size=len(NAMES), unique=True),
    permissions=st.sets(st.sampled_from(["view", "add_ips", "delete_ips"]), min_size=1),
    bad_header=st.sampled_from(["\nx", "\r\nx: y", "\n"]),
)
@example([f"Secret{n:02d}Marker" for n in range(len(NAMES))], {"view"}, "\nx")
def test_property_4_secrets_stay_hidden(app, provider, dead_port, cores, permissions,
                                        bad_header):
    """**Property 4: Secrets stay hidden**

    **Validates: Requirements 3.7, 3.8, 11.4**
    """
    values = {name: f"Zq{core}" for name, core in zip(NAMES, cores)}
    clear_tables()
    log, root = _Log(), logging.getLogger()
    level = root.level
    root.addHandler(log)
    root.setLevel(logging.INFO)
    try:
        with pytest.MonkeyPatch.context() as monkeypatch:
            clock = FakeClock().install(monkeypatch)
            web, issued = Browser(app), []
            _sso(web, provider, dead_port, values)
            _devices(web, dead_port, values)
            _forwarding(web, dead_port, values, bad_header)
            _api_keys(web, clock, sorted(permissions), issued)
            _honeypots(web, clock, issued)
            for page in ("/settings/general", "/settings/security", "/settings/users",
                         "/settings/honeypot", "/operations", "/api/operations", "/dashboard"):
                web.send("GET", page)

        with get_db() as conn:
            audit = str([tuple(r) for r in conn.execute("SELECT * FROM audit_log")])
        stored = b""
        for path in (os.environ["DATABASE_PATH"], os.environ["DATABASE_PATH"] + "-wal"):
            if os.path.exists(path):
                with open(path, "rb") as handle:
                    stored += handle.read()
        places = {"audit log": audit, "log": "\n".join(log.lines),
                  "responses": "\n".join(web.seen)}
        assert "SSO sign-in refused" in audit and "token endpoint answered" in audit
        for secret in [*values.values(), *issued]:
            assert secret.encode() not in stored, f"{secret} is in the database"
            for place, text in places.items():
                at = text.find(secret)
                assert at < 0, f"{secret} is in the {place}: {text[max(0, at - 300):at + 80]}"
    finally:
        root.removeHandler(log)
        root.setLevel(level)
        clear_tables()

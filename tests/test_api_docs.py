"""The API documentation page (Requirements 10.1 to 10.5)."""
import html
import io
import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from config import Config
from conftest import login
from database import get_db
from services import access_policy, api_docs
from services.dns_block_manager import DNSBlockManager
from services.feed_parser import FeedParser

TABLES = ("api_keys", "feeds", "dns_block_entries", "honeypot_instances", "honeypot_alerts",
          "honeypot_block_entries", "block_entries")
BY_NAME = {e.endpoint: e for e in api_docs.ENDPOINTS}


@pytest.fixture
def docs(client):
    login(client)

    def fetch(**kwargs):
        response = client.get("/settings/api/docs", **kwargs)
        assert response.status_code == 200
        return html.unescape(response.get_data(as_text=True))

    return fetch


@pytest.fixture
def set_public_url():
    def store(value):
        with get_db() as conn:
            conn.execute("UPDATE app_settings SET public_url = ? WHERE id = 1", (value,))

    yield store
    store("")


def test_the_structure_matches_the_policy_and_the_routes(app):
    names = [e.endpoint for e in api_docs.ENDPOINTS]
    assert len(names) == len(set(names))
    assert set(names) == set(access_policy.API_PERMISSION) | access_policy.TOKEN
    routes = {r.endpoint: r for r in app.url_map.iter_rules()}
    for e in api_docs.ENDPOINTS:
        assert routes[e.endpoint].rule == e.path and e.method in routes[e.endpoint].methods
        assert {401, 429} <= {status for status, _ in e.all_errors}


def test_the_page_documents_every_endpoint_and_explains_access(docs):
    text = docs()
    sections = dict(re.findall(r'data-endpoint="([^"]+)">(.*?)</section>', text, re.DOTALL))
    assert set(sections) == set(BY_NAME)
    for name, body in sections.items():
        e = BY_NAME[name]
        assert f"{e.method}</span><code>{e.path}</code>" in body
        permission = access_policy.API_PERMISSION.get(name)
        assert (f"<code>{access_policy.PERMISSIONS[permission]}</code>" if permission
                else "Honeypot token") in body
        for part in ("Request fields", "Example request: curl", "Example request: PowerShell",
                     "Example response", "Error codes", "Invoke-RestMethod", "curl -X"):
            assert part in body, (name, part)
        assert all(f"<code>{f.name}</code>" in body for f in e.fields)
    for heading in ("Authentication", "API permissions", "Lifetime"):
        assert f">{heading}</h6>" in text
    assert 'href="/settings/api"' in text


def test_the_keys_page_links_to_the_documentation(client):
    login(client)
    assert 'href="/settings/api/docs"' in client.get("/settings/api").get_data(as_text=True)


def test_examples_hold_placeholders_not_a_real_key(client, docs):
    key = client.post("/api/v1/keys", headers={"X-CSRF-Token": login(client)},
                      json={"name": "docs", "permissions": ["view"]}).get_json()["key"]
    try:
        text = docs()
        assert key not in text and key[:8] not in text
        assert not re.search(r"soc_[\w-]{20}", text)  # nothing shaped like a key
        for e in api_docs.ENDPOINTS:
            header = ("X-Honeypot-Token: YOUR_HONEYPOT_TOKEN" if e.uses_token
                      else "X-API-Key: YOUR_API_KEY")
            assert header in api_docs.curl_example(e, "https://soc.example.com")
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM api_keys")


def test_addresses_use_the_public_url_or_else_the_request(docs, set_public_url):
    assert "'http://localhost/api/v1/block'" in docs()
    set_public_url("https://soc.example.com/")
    text = docs()
    assert "'https://soc.example.com/api/v1/block'" in text
    assert "http://localhost/api" not in text


def test_a_soc_operator_cannot_open_the_documentation():
    assert not access_policy.role_allows("soc_operator", "settings.api_docs_page")


@settings(max_examples=100, deadline=None)
@given(host=st.from_regex(r"[a-z][a-z0-9-]{0,20}(\.[a-z]{2,6}){0,2}(:[1-9][0-9]{0,3})?",
                          fullmatch=True),
       scheme=st.sampled_from(["http", "https"]))
def test_every_example_address_starts_with_the_base(host, scheme):
    """**Validates: Requirements 10.4, 10.5**"""
    base = f"{scheme}://{host}"
    for item in api_docs.documentation(base):
        for example in (item["curl"], item["powershell"]):
            assert f"'{base}/api/v1/" in example
            assert "YOUR_API_KEY" in example or "YOUR_HONEYPOT_TOKEN" in example


def test_example_requests_get_the_documented_response_fields(app, client, monkeypatch):
    """Send each documented request, so that the examples cannot drift from the routes."""
    from routes import honeypot_routes

    monkeypatch.setattr(FeedParser, "fetch_and_parse",
                        lambda self, url: self.parse_content("192.0.2.10\n"))
    monkeypatch.setattr(DNSBlockManager, "_execute_dig", lambda *a, **k: "192.0.2.20\n")
    monkeypatch.setattr(honeypot_routes, "OFFLINE_BUNDLE_PATH", Config.DATABASE_PATH + ".none")
    key = client.post("/api/v1/keys", headers={"X-CSRF-Token": login(client)},
                      json={"name": "docs", "permissions": list(access_policy.PERMISSIONS)}
                      ).get_json()["key"]
    with get_db() as conn:
        device_id = conn.execute("INSERT INTO managed_devices (hostname, device_type)"
                                 " VALUES ('docs.invalid', 'linux')").lastrowid
    secrets = {"X-API-Key": key}

    def send(name, path=None):
        e = BY_NAME[name]
        response = app.test_client().open(
            path or e.example_path or e.path, method=e.method, headers=secrets,
            **({"json": e.body} if e.body is not None else {}))
        if name == "honeypot.offline_bundle_download":
            assert response.status_code == 404  # not built here
            io.BytesIO(response.data).close()
            return None
        assert response.status_code == 200, (name, response.get_data(as_text=True))
        data = response.get_json()
        assert set(data) >= set(e.response), (name, set(e.response) - set(data))
        for field, value in e.response.items():
            if isinstance(value, list) and value and isinstance(value[0], dict):
                assert data[field], (name, field)
                # Feeds and DNS entries differ in one field, so compare over all items
                assert ({k for item in data[field] for k in item}
                        == {k for item in value for k in item}), (name, field)
            elif field in ("list", "stats"):
                assert set(data[field]) == set(value), (name, field)
        return data

    try:
        operation = send("external_api.block_ip")["operation_id"]
        send("external_api.get_operation", f"/api/v1/operations/{operation}")
        for name in ("external_api.block_bulk", "external_api.get_blocklist",
                     "external_api.unblock_ip", "external_api.create_feed",
                     "external_api.create_dns_block", "external_api.get_lists"):
            send(name)
        secrets["X-Honeypot-Token"] = send("honeypot.api_register_instance")["token"]
        for name in ("honeypot.receive_alert", "honeypot.api_instances", "honeypot.api_alerts",
                     "honeypot.api_blocked", "honeypot.api_stats",
                     "honeypot.offline_config_download", "honeypot.offline_bundle_download"):
            send(name)
    finally:
        with get_db() as conn:
            for table in TABLES:
                conn.execute(f"DELETE FROM {table}")
            conn.execute("DELETE FROM operation_queue")
            conn.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))

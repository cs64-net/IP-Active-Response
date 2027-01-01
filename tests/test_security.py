import glob

import pytest
from paramiko import RSAKey, SSHClient

from clients.linux_client import LinuxClient
from clients.net_security import apply_host_key_policy, apply_security
from scripts.build_offline_bundle import DEFAULT_SOURCE, read_dependencies
from services.honeypot_manager import HoneypotManager
from services.server_address import normalize_server_url
from config import Config
from conftest import PASSWORD, login, token
from database import get_db, init_db
from services.blocklist_service import BlocklistService
from services.feed_parser import FeedParser
from services.url_guard import check_url


@pytest.mark.parametrize("value", [
    "fe80::1%;reboot", "fe80::1%$(id)", "fe80::1%x\ncommit", "0.0.0.0/0", "::/0", "1.2.3.4;id",
])
def test_dangerous_addresses_rejected(value):
    assert not BlocklistService().validate_ip(value)[0]


@pytest.mark.parametrize("value", ["10.0.0.1", "192.168.0.0/24", "2001:db8::1"])
def test_normal_addresses_accepted(value):
    assert BlocklistService().validate_ip(value)[0]


def test_feed_drops_injected_cidr():
    parsed = FeedParser(BlocklistService()).parse_content(
        '{"cidr": "8.8.8.8/32"}\n{"cidr": "fe80::1%;reboot/128"}')
    assert parsed.ip_set == {"8.8.8.8/32"}


def test_old_unsafe_rows_are_purged(app):
    with get_db() as conn:
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES ('fe80::1%;x/128','t')")
    init_db(Config.DATABASE_PATH)
    with get_db() as conn:
        assert not conn.execute("SELECT 1 FROM block_entries WHERE instr(ip_address, '%')").fetchone()


def test_linux_batch_command_is_quoted():
    cmd = LinuxClient("h", 22, "u")._build_batch_cmd(["1.1.1.1/32';id;'"], "add")
    assert cmd.startswith("bash -c '") and "'\"'\"'" in cmd


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/x", "http://169.254.169.254/latest", "http://[::1]/x", "file:///etc/passwd",
])
def test_ssrf_targets_refused(url):
    with pytest.raises(ValueError):
        check_url(url)


def test_random_secret_key_and_cookie_flags(app):
    assert len(app.config["SECRET_KEY"]) == 64
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_post_without_csrf_token_rejected(client):
    login(client)
    response = client.post("/users/add", json={"username": "evil", "password": "x" * 12})
    assert response.status_code == 400


def test_post_with_csrf_token_accepted(client):
    csrf = login(client)
    response = client.post("/settings/protected-ranges/add", json={"range": "10.0.0.0/8"},
                           headers={"X-CSRF-Token": csrf})
    assert response.get_json()["success"]


def test_login_requires_csrf(client):
    response = client.post("/login", data={"username": "analyst", "password": PASSWORD})
    assert response.status_code == 400


def test_api_uses_key_not_csrf(client):
    response = client.post("/api/v1/block", json={"ip": "1.2.3.4"})
    assert response.status_code == 401


def test_flagged_account_must_change_its_password(client):
    with get_db() as conn:
        conn.execute("INSERT INTO users (username, password_hash, must_change_password, role) "
                     "SELECT 'fresh', password_hash, 1, 'admin' FROM users WHERE username='analyst'")
    try:
        headers = {"X-CSRF-Token": login(client, "fresh")}
        blocked = client.post("/users/add", json={"username": "abc", "password": "x" * 12},
                              headers=headers)
        assert blocked.status_code == 403
        assert client.get("/settings").status_code == 302
        same = {"current_password": PASSWORD, "new_password": PASSWORD}
        assert client.post("/users/change-password", json=same, headers=headers).status_code == 400
        new = {"current_password": PASSWORD, "new_password": "another-long-password"}
        assert client.post("/users/change-password", json=new, headers=headers).status_code == 200
        assert client.get("/settings", follow_redirects=True).status_code == 200
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM users WHERE username='fresh'")


def test_removed_user_loses_session(client):
    with get_db() as conn:
        conn.execute("INSERT INTO users (username, password_hash, role) SELECT 'temp', password_hash, "
                     "'admin' FROM users WHERE username='analyst'")
    login(client, "temp")
    assert client.get("/users").status_code == 200
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE username='temp'")
    assert client.get("/users").status_code == 302


@pytest.mark.parametrize("field,value", [
    ("group_name", "x; reload"), ("group_name", "a\ncommit"), ("hostname", "h`id`"),
])
def test_device_cli_injection_refused(client, field, value):
    csrf = login(client)
    body = {"device_type": "cisco_ios", "hostname": "10.0.0.2", field: value}
    response = client.post("/devices/add-json", json=body, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 400 and "Invalid characters" in response.get_json()["message"]


def test_security_headers(client):
    headers = client.get("/login").headers
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.parametrize("path", [
    "/dashboard", "/devices", "/settings", "/settings/api", "/honeypot", "/feeds", "/dns-blocks", "/operations",
    "/about",
])
def test_pages_render(client, path):
    login(client)
    response = client.get(path, follow_redirects=True)
    assert response.status_code == 200 and b'name="csrf-token"' in response.data


def test_saved_secrets_not_in_html(client):
    csrf = login(client)
    with get_db() as conn:
        conn.execute("INSERT INTO managed_devices (hostname, device_type, block_method, ssh_key, "
                     "ssh_password, verify_identity) VALUES ('10.9.9.9','linux','null_route',"
                     "'PRIVATE-KEY-MARKER','PASSWORD-MARKER',0)")
        conn.execute("UPDATE app_settings SET elastic_api_key='ELASTIC-MARKER'")
    html = client.get("/devices").data + client.get("/honeypot").data
    for marker in (b"PRIVATE-KEY-MARKER", b"PASSWORD-MARKER", b"ELASTIC-MARKER"):
        assert marker not in html
    assert csrf


def test_every_ssh_client_checks_host_keys():
    for path in glob.glob("clients/*_client.py"):
        assert "AutoAddPolicy" not in open(path, encoding="utf-8").read(), path


def test_changed_host_key_is_detected(tmp_path, monkeypatch):
    monkeypatch.setenv("KNOWN_HOSTS_PATH", str(tmp_path / "known_hosts"))
    key = RSAKey.generate(2048)
    first = SSHClient()
    apply_host_key_policy(first, True)
    first._transport = type("Transport", (), {"_log": lambda *args: None})()
    first._policy.missing_host_key(first, "fw1", key)
    second = SSHClient()
    apply_host_key_policy(second, True)
    assert second.get_host_keys().lookup("fw1")["ssh-rsa"] == key


def test_identity_checks_are_off_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("KNOWN_HOSTS_PATH", str(tmp_path / "known_hosts"))
    apply_host_key_policy(SSHClient())
    assert not (tmp_path / "known_hosts").exists()
    with get_db() as conn:
        columns = {r["name"]: r["dflt_value"] for r in conn.execute("PRAGMA table_info(managed_devices)")}
    assert columns["verify_identity"] == "0"


def _linux_with_output(monkeypatch, stdout, stderr=""):
    linux = LinuxClient("h", 22, "u", password="p")
    monkeypatch.setattr(linux, "_get_ssh_client", lambda: type("C", (), {"close": lambda s: None})())

    def run(_client, cmd):
        # Route reads succeed on an empty table; only the change batch misbehaves
        if cmd == "ip -V":
            return 0, "ip utility, iproute2-6.1.0", ""
        if " route show " in cmd or "rt_protos" in cmd:
            return 0, "", ""
        return 1, stdout, stderr

    monkeypatch.setattr(linux, "_run_cmd", run)
    return linux


def test_linux_bulk_reports_failure_when_nothing_ran(monkeypatch):
    linux = _linux_with_output(monkeypatch, "", "bash: sudo: command not found")
    result = linux.add_null_routes_bulk(["1.1.1.1/32"])
    assert not result["success"] and result["failed"][0]["ip"] == "1.1.1.1/32"
    # Nothing is owned on an empty table, so a removal changes nothing
    result = linux.remove_null_routes_bulk(["1.1.1.1/32"])
    assert not result["success"] and result["skipped"] == ["1.1.1.1/32"]


def test_linux_bulk_counts_only_confirmed(monkeypatch):
    linux = _linux_with_output(monkeypatch, "OK 1.1.1.1/32", "RTNETLINK answers: Network is unreachable")
    result = linux.add_null_routes_bulk(["1.1.1.1/32", "2.2.2.2/32"])
    assert result["success"] == ["1.1.1.1/32"] and result["failed"][0]["ip"] == "2.2.2.2/32"


def test_identity_setting_can_be_toggled(client):
    csrf = login(client)
    with get_db() as conn:
        device_id = conn.execute("INSERT INTO managed_devices (hostname, device_type, block_method) "
                                 "VALUES ('10.8.8.8','linux','null_route')").lastrowid
    for ticked, expected in ((True, 1), (False, 0)):
        form = {"csrf_token": csrf, "verify_identity_present": "1", "hostname": "10.8.8.8"}
        if ticked:
            form["verify_identity"] = "1"
        client.post(f"/devices/edit/{device_id}", data=form)
        with get_db() as conn:
            row = conn.execute("SELECT verify_identity FROM managed_devices WHERE id=?", (device_id,))
            assert row.fetchone()[0] == expected


def test_honeypot_name_cannot_break_out_of_confirm(client):
    csrf = login(client)
    assert add_honeypot(client, csrf, "x');alert(1);//", "10.1.1.2", {"ssh": 2222}).get_json()["success"]
    page = client.get("/honeypot").data
    assert b"data-confirm=\"Delete instance x&#39;);alert(1);//?" in page and b"x');alert(1)" not in page

def test_connection_settings_apply_to_clients(client):
    csrf = login(client)
    device = type("D", (), {})
    off = apply_security(device(), {})
    assert not (off.verify_tls or off.verify_identity or off.legacy_ssh)
    assert apply_security(device(), {"ssh_legacy": 1}).legacy_ssh
    client.post("/settings/connection-security", data={"csrf_token": csrf, "verify_tls": "1",
                                                      "ssh_legacy_algorithms": "1"})
    on = apply_security(device(), {})
    assert on.verify_tls and on.legacy_ssh and not on.verify_identity
    client.post("/settings/connection-security", data={"csrf_token": csrf})
    assert not apply_security(device(), {}).verify_tls


def test_https_alerts_accept_self_signed_unless_verifying(app):
    manager = HoneypotManager(db_path=Config.DATABASE_PATH)
    config = manager.generate_instance_config({"name": "h", "services": []}, "t", "https://soc")
    assert config["logger"]["kwargs"]["handlers"]["webhook"]["verify"] is False


def test_bundle_dependencies_follow_pyproject():
    packages = read_dependencies(DEFAULT_SOURCE)
    assert "scapy" in packages and "twisted" in packages and "setuptools" in packages


def add_honeypot(client, csrf, name, ip, services):
    return client.post("/honeypot/instances/add", headers={"X-CSRF-Token": csrf},
                       json={"name": name, "ip_address": ip, "services": services})


def test_config_contains_only_selected_services(client):
    csrf = login(client)
    data = add_honeypot(client, csrf, "only-ssh", "10.3.0.1", {"ssh": 2022}).get_json()
    enabled = [k for k in data["config"] if k.endswith(".enabled")]
    assert enabled == ["ssh.enabled"] and data["config"]["ssh.port"] == 2022
    served = client.get("/api/v1/honeypot/offline/config",
                        headers={"X-Honeypot-Token": data["token"]}).get_json()
    assert served == data["config"]


@pytest.mark.parametrize("ip,services", [
    ("nope", {"ssh": 22}), ("10.3.0.2", {}), ("10.3.0.2", {"bogus": 1}),
    ("10.3.0.2", {"ssh": 70000}), ("10.3.0.2", {"ssh": 80, "http": 80}),
])
def test_bad_registration_rejected(client, ip, services):
    assert add_honeypot(client, login(client), "bad", ip, services).status_code == 400


def test_connection_status_and_dashboard_tab(client):
    csrf = login(client)
    data = add_honeypot(client, csrf, "trap", "10.3.0.3", {"ftp": 21}).get_json()
    status = f"/honeypot/instances/{data['id']}/status"
    assert client.get(status).get_json()["connected"] is False
    token_header = {"X-Honeypot-Token": data["token"]}
    client.post("/api/v1/honeypot/alert", json={"logtype": 1001, "src_host": ""}, headers=token_header)
    assert client.get(status).get_json()["connected"] is True
    client.post("/api/v1/honeypot/alert", headers=token_header, json={
        "logtype": 2000, "src_host": "203.0.113.50", "dst_port": 21,
        "logdata": {"USERNAME": "root", "PASSWORD": "SECRET-GUESS"}})
    response = client.get("/api/dashboard/honeypot")
    entry = next(e for e in response.get_json()["items"] if e["ip_address"] == "203.0.113.50/32")
    assert entry["honeypots"] == ["trap"] and entry["services"] == ["ftp"] and entry["blocked"]
    assert entry["detail"] == "port 21, tried user 'root'" and b"SECRET-GUESS" not in response.data
    removed = client.post("/honeypot/unblock/203.0.113.50/32",
                          headers={"X-CSRF-Token": csrf, "X-Requested-With": "XMLHttpRequest"})
    assert removed.get_json()["success"]


@pytest.mark.parametrize("value,expected", [
    ("192.168.0.61", "http://192.168.0.61:8000"), ("192.168.0.61:9000", "http://192.168.0.61:9000"),
    ("https://soc.lan", "https://soc.lan"), ("http://soc.lan:8000/", "http://soc.lan:8000"),
    ("fd00::5", "http://[fd00::5]:8000"), ("", ""),
])
def test_server_address_normalised(value, expected):
    assert normalize_server_url(value, "https://proxy.example/") == expected


@pytest.mark.parametrize("value", [
    "1.2.3.4; reboot", "$(id)", "http://a b", "ftp://h", "http://h/path", "http://u@h",
    "h:99999", "h'x", "a`id`", "[fe80::1%;x]",
])
def test_unsafe_server_address_rejected(value):
    with pytest.raises(ValueError):
        normalize_server_url(value, "http://x:8000/")


def test_server_address_precedence(client):
    csrf = login(client)

    def register(name, ip, **extra):
        return client.post("/honeypot/instances/add", headers={"X-CSRF-Token": csrf},
                           json={"name": name, "ip_address": ip, "services": {"ssh": 2222}, **extra}).get_json()

    def served(data):
        config = client.get("/api/v1/honeypot/offline/config",
                            headers={"X-Honeypot-Token": data["token"]}).get_json()
        return config["logger"]["kwargs"]["handlers"]["webhook"]["url"]

    def central(value):
        client.post("/settings/honeypot-server", data={"csrf_token": csrf, "honeypot_server_url": value})

    assert register("s-browser", "10.4.0.1")["soc_url"] == "http://localhost"
    central("10.20.0.1:8000")
    from_setting = register("s-central", "10.4.0.2")
    override = register("s-override", "10.4.0.3", server_url="10.30.0.1:8000")
    assert from_setting["soc_url"] == "http://10.20.0.1:8000"
    assert served(from_setting).startswith("http://10.20.0.1:8000/")
    assert override["soc_url"] == "http://10.30.0.1:8000"
    assert served(override).startswith("http://10.30.0.1:8000/")
    assert register("s-bad", "10.4.0.4", server_url="x;id")["success"] is False
    central("")

"""Layouts with 1, 10, 100 and 1,000 fake devices (Requirement 27).

The first tests check response shapes and size bounds. The last one opens the
pages in a headless browser, 1280 pixels wide, and looks for controls that are
overlapped, clipped or outside the page. It is skipped without a browser.

**Validates: Requirements 27.4, 27.5, 27.7**
"""
import json
import re
import shutil
import subprocess
import threading

import pytest
from werkzeug.serving import make_server

from conftest import login
from database import get_db
from engine_fakes import add_device, make_db
from test_engine_ui_list import _browser

COUNTS = (1, 10, 100, 1000)
THRESHOLD = 20  # the default Summary_Threshold
PAGE = 25
IPS = [f"203.0.113.{n}/32" for n in range(1, 4)] + ["2001:db8:85a3:1234:5678:8a2e:370:7334/128"]


@pytest.fixture
def db(client, tmp_path, monkeypatch):
    login(client)  # in the app's database, before the test one replaces it
    with client.session_transaction() as session:  # no first-login popups
        session.pop("show_welcome", None)
    return make_db(tmp_path, monkeypatch)


def seed(path, count):
    """*count* devices with long names, each with every listed IP in some state."""
    devices = [add_device(
        path, hostname=f"edge-firewall-{i:04}.branch-office.example.invalid",
        friendly_name=f"Branch office edge firewall {i:04}" if i % 2 else "",
        status=("online", "online", "offline")[i % 3]) for i in range(count)]
    statuses = ("success", "failed", "pending", "in_progress")
    with get_db(path) as conn:
        conn.execute("INSERT INTO honeypot_instances (id, name, ip_address, token_hash,"
                     " token_prefix) VALUES (1, 'trap', '192.0.2.1', 'h', 'p')")
        for entry, ip in enumerate(IPS, 1):
            conn.execute("INSERT INTO block_entries (id, ip_address, added_by, note) VALUES"
                         " (?, ?, 'analyst', 'Reported by the security operations centre')",
                         (entry, ip))
            conn.execute("INSERT INTO honeypot_block_entries (ip_address, instance_id,"
                         " service_name) VALUES (?, 1, 'ssh')", (ip,))
            conn.executemany(
                "INSERT INTO push_statuses (block_entry_id, device_id, status, error_message)"
                " VALUES (?, ?, ?, 'device rejected the command')",
                [(entry, device_id, statuses[n % 4]) for n, device_id in enumerate(devices)])
        conn.executemany(
            "INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses,"
            " status, ip_count) VALUES ('operation-1', ?, 'add', ?, 'pending', ?)",
            [(device_id, json.dumps(IPS), len(IPS)) for device_id in devices])
        conn.executemany(
            "INSERT INTO failed_items (device_id, ip, action, kind, message, operation_id)"
            " VALUES (?, ?, 'add', 'rejected', 'device rejected the command', 'operation-1')",
            [(device_id, IPS[0]) for device_id in devices[1::4]])
    return devices


def get(client, url):
    response = client.get(url)
    assert response.status_code == 200, url
    return response


@pytest.mark.parametrize("count", COUNTS)
def test_status_rows_and_response_sizes(client, db, count):
    seed(db, count)
    many = count > THRESHOLD

    for url in ("/api/dashboard", "/api/dashboard/honeypot"):
        response = get(client, url)
        entries = response.get_json()["items"]
        assert len(entries) == len(IPS)
        for entry in entries:
            if many:
                assert set(entry["push_status"]) == {"counts"}
                assert sum(entry["push_status"]["counts"].values()) == count
            else:
                assert len(entry["push_status"]["badges"]) == count
        # Only the device list of the dashboard may grow with the devices
        devices = len(response.get_json().get("devices", []))
        assert len(response.data) < 8000 + 700 * devices + (0 if many else 1500 * count)

    response = get(client, "/api/operations")  # the previous, unpaged response
    assert len(response.get_json()["operations"]) >= 1
    response = get(client, f"/api/operations?page={1}&page_size={PAGE}")
    [operation] = response.get_json()["items"]
    assert operation["device_count"] == count
    assert sum(operation["devices"].values()) == count
    assert sum(operation["counts"].values()) == count * len(IPS)
    assert len(response.data) < 2000  # one entry, however many devices

    for url in (f"/api/operations/operation-1/rows?page_size={PAGE}",
                f"/api/push-status/items?operation_id=operation-1&page_size={PAGE}",
                f"/api/devices/status?page_size={PAGE}"):
        response = get(client, url)
        assert len(response.get_json()["items"]) == min(PAGE, count * (1 if "items" not in url
                                                                       else len(IPS)))
        assert len(response.data) < 1000 + 600 * PAGE


@pytest.mark.parametrize("count", COUNTS)
def test_block_and_unblock_report_one_summary(client, db, count):
    seed(db, count)
    token = client.get("/operations").text.split('name="csrf-token" content="')[1].split('"')[0]
    headers = {"X-CSRF-Token": token}
    for url, body in (
            ("/blocklist/add", {"ip_address": "198.51.100.7"}),
            ("/blocklist/remove-bulk", {"ip_addresses": IPS[:2]})):
        response = client.post(url, json=body, headers=headers)
        data = response.get_json()
        assert data["success"], data
        assert ("summary" in data) == (count > THRESHOLD)
        assert len(response.data) < 1000  # nothing is listed per device


# Run inside each page once it has settled. Elements inside a box that scrolls
# sideways (.table-responsive) are reachable, so they are not reported there.
MEASURE = """<script>setTimeout(function () {
  var width = document.documentElement.clientWidth, problems = [];
  function shown(e) {
    var r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && !e.closest('.modal, .batch-bar');
  }
  function scroller(e) {
    for (e = e.parentElement; e && e !== document.body; e = e.parentElement) {
      if (/auto|scroll/.test(getComputedStyle(e).overflowX)) return e;
    }
    return null;
  }
  function name(e) { return e.tagName + ' ' + (e.textContent || e.name || '').trim().slice(0, 40); }
  if (document.documentElement.scrollWidth > width + 1) problems.push('page scrolls sideways');
  document.querySelectorAll('.table-responsive').forEach(function (box) {
    if (shown(box) && box.scrollWidth > box.clientWidth + 1) {
      problems.push('table wider than its card by ' + (box.scrollWidth - box.clientWidth));
    }
  });
  var controls = Array.prototype.filter.call(
    document.querySelectorAll('a, button, input, select, textarea, .badge'), shown);
  controls.forEach(function (e) {
    var r = e.getBoundingClientRect();
    if (!scroller(e) && (r.right > width + 1 || r.left < -1)) problems.push('outside: ' + name(e));
    if (e.matches('button, .badge') && e.scrollWidth > e.clientWidth + 1) problems.push('clipped: ' + name(e));
  });
  var boxes = controls.map(function (e) { return [e, e.getBoundingClientRect()]; })
    .sort(function (a, b) { return a[1].top - b[1].top; });
  for (var i = 0; i < boxes.length; i++) {
    for (var j = i + 1; j < boxes.length && boxes[j][1].top < boxes[i][1].bottom - 2; j++) {
      var a = boxes[i], b = boxes[j];
      if (a[0].contains(b[0]) || b[0].contains(a[0]) || a[0].closest('.input-group')) continue;
      if (Math.min(a[1].right, b[1].right) - Math.max(a[1].left, b[1].left) > 2) {
        problems.push('overlap: ' + name(a[0]) + ' / ' + name(b[0]));
      }
    }
  }
  var out = document.createElement('pre');
  out.id = 'layout-report';
  out.textContent = JSON.stringify({
    width: width, height: document.documentElement.scrollHeight, problems: problems.slice(0, 20),
    rows: document.querySelectorAll('tbody tr').length,
    cards: document.querySelectorAll('.device-card').length});
  document.body.append(out);
}, 3000);</script>"""


@pytest.fixture
def server(app, client, db):
    """Serve the app to the browser with the logged-in session and the measuring script."""
    cookie = f"session={client.get_cookie('session').value}"

    def wrapped(environ, start_response):
        environ["HTTP_COOKIE"] = cookie
        captured = {}
        body = b"".join(app.wsgi_app(environ, lambda s, h, e=None: captured.update(s=s, h=h)))
        if b"</body>" in body:
            body = body.replace(b"</body>", MEASURE.encode() + b"</body>")
        headers = [(k, v) for k, v in captured["h"]
                   if k.lower() not in ("content-length", "content-security-policy")]
        start_response(captured["s"], headers + [("Content-Length", str(len(body)))])
        return [body]

    instance = make_server("127.0.0.1", 0, wrapped, threaded=True)
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{instance.server_port}"
    instance.shutdown()
    thread.join(10)
    instance.server_close()


def measure(url, profile, *extra):
    dom = subprocess.run(
        [_browser(), "--headless", "--disable-gpu", "--no-first-run", "--hide-scrollbars",
         "--window-size=1302,900", f"--user-data-dir={profile}",
         "--virtual-time-budget=8000", *extra, "--dump-dom", url],
        capture_output=True, encoding="utf-8", errors="replace", timeout=90, check=True,
    ).stdout
    match = re.search(r'<pre id="layout-report">(.+?)</pre>', dom, re.DOTALL)
    assert match, dom[-2000:]
    return json.loads(match[1].replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))


PAGES = ("/dashboard", "/operations", "/devices",
         "/settings/general", "/settings/engine", "/settings/security", "/settings/users",
         "/settings/sso", "/settings/honeypot", "/settings/api", "/settings/api/docs", "/settings/account", "/honeypot")


@pytest.mark.skipif(_browser() is None, reason="no Chromium-based browser installed")
@pytest.mark.parametrize("count", COUNTS)
def test_pages_have_no_overlapped_or_clipped_controls(server, db, tmp_path, count):
    seed(db, count)
    found = {}
    for page in PAGES:
        report = measure(server + page, tmp_path / "profile")
        assert report["width"] == 1280, report
        if report["problems"]:
            found[page] = report["problems"]
        print(count, page, report["height"], report["cards"], report["problems"])
        many = count > THRESHOLD
        if page == "/dashboard":
            assert report["cards"] == (0 if many else count), report
        elif page == "/devices":
            assert report["cards"] == (min(count, 24) if many else count), report
    assert not found

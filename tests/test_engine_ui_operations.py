"""The grouped Operations Log page (Requirements 16.1, 16.4, 16.5, 16.8, 16.10).

**Validates: Requirements 16.1, 16.4, 16.5, 16.8, 16.10**

The page script runs in a headless browser against responses taken from the real
routes; that test is skipped where no Chromium-based browser is installed.
"""

import json
import re
import subprocess

import pytest

from conftest import login
from database import get_db
from test_engine_api_operations import A, B, db, seed  # noqa: F401 (db is a fixture)
from test_engine_ui_list import APP_JS, _browser


def test_rows_of_one_operation_are_paged_and_bounded(client, db):
    _, bad, _ = seed(db)
    data = client.get("/api/operations/op1/rows?page_size=1").get_json()
    assert (data["total"], data["pages"], len(data["items"])) == (2, 2, 1)
    [row] = data["items"]
    assert (row["device_id"], row["failed_ips"], row["failed_count"], row["ip_count"],
            row["cancellable"]) == (bad, [A], 1, 2, False)
    assert client.get("/api/operations/op1/rows?page=0").status_code == 400


def test_cancel_one_operation(client, db):
    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    seed(db)
    page = client.get("/api/operations?page=1").get_json()["items"]
    assert [(o["operation_id"], o["cancellable"]) for o in page] == [
        ("op2", True), ("op1", False)]
    assert client.post("/api/operations/group/nope/cancel").status_code == 404
    assert client.post("/api/operations/group/op1/cancel").status_code == 400
    assert client.post("/api/operations/group/op2/cancel").status_code == 200
    with get_db(db) as conn:
        assert [r[0] for r in conn.execute(
            "SELECT status FROM operation_queue WHERE operation_id = 'op2'")] == ["cancelled"]


SCRIPT = r"""
var calls = [];
window.fetch = function (url, options) {
    var path = url.split('?')[0];
    calls.push((options && options.method || 'GET') + ' ' + path);
    var body = RESPONSES[path] || {message: 'ok'};
    return Promise.resolve({ok: true, json: function () { return Promise.resolve(body); }});
};
window.onerror = function (message) { calls.push('error ' + message); };
"""

CHECK = r"""
function tick() { return new Promise(function (done) { setTimeout(done, 50); }); }
(async function () {
    await tick();
    var out = {};
    function $(s) { return document.querySelector(s); }
    out.rows = document.querySelectorAll('#ops-list tbody tr').length;
    out.failed = $('#sum-failed').textContent;
    $('#ops-list [title="Retry the failures of this operation"]').click();
    $('#ops-list [title="Dismiss the failures of this operation"]').click();
    $('#ops-list [title="Cancel this operation"]').click();
    Array.from(document.querySelectorAll('[title="Show devices"]')).pop().click();
    await tick();
    $('#ops-detail [title="Retry this IP on this device"]').click();
    await tick();
    out.detail = $('#ops-detail tbody').textContent;
    out.calls = calls;
    var pre = document.createElement('pre');
    pre.id = 'out';
    pre.textContent = JSON.stringify(out);
    document.body.append(pre);
})();
"""


@pytest.mark.skipif(_browser() is None, reason="no Chromium-based browser installed")
def test_page_draws_groups_and_sends_each_action(client, db, tmp_path):
    seed(db)
    urls = {"/api/operations": "?page=1", "/api/operations/summary": "",
            "/api/operations/op1/rows": ""}
    responses = {path: client.get(path + query).get_json() for path, query in urls.items()}
    page = client.get("/operations").get_data(as_text=True)
    assert 'id="audit-tab"' in page
    page = re.sub(r"<script[^>]+src=[^>]*></script>|<link[^>]*>", "", page)
    head = (f"<head><script>var RESPONSES = {json.dumps(responses)};{SCRIPT}</script>"
            f'<script src="{APP_JS.as_uri()}"></script>')
    harness = tmp_path / "operations.html"
    harness.write_text(page.replace("<head>", head, 1).replace(
        "</body>", f"<script>{CHECK}</script></body>"), encoding="utf-8")
    dom = subprocess.run(
        [_browser(), "--headless", "--disable-gpu", "--no-first-run",
         "--allow-file-access-from-files", f"--user-data-dir={tmp_path / 'profile'}",
         "--virtual-time-budget=3000", "--dump-dom", harness.as_uri()],
        capture_output=True, encoding="utf-8", timeout=60, check=True,
    ).stdout
    match = re.search(r'<pre id="out">(.+?)</pre>', dom, re.DOTALL)
    assert match, dom[-3000:]
    out = json.loads(match[1].replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))
    assert (out["rows"], out["failed"]) == (2, "1"), out
    assert A in out["detail"] and B in out["detail"]
    assert not [c for c in out["calls"] if c.startswith("error")], out["calls"]
    for call in ("POST /api/retry", "POST /api/failures/dismiss",
                 "POST /api/operations/group/op2/cancel", "GET /api/operations/op1/rows"):
        assert call in out["calls"]
    assert out["calls"].count("POST /api/retry") == 2

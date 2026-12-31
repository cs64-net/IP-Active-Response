"""The ``ui.list`` paging helper, run in a headless browser (Requirements 16.8, 24.6).

**Validates: Requirements 16.8, 24.6**

Skipped where no Chromium-based browser is installed. The page answers the
helper's requests itself, so that the test controls when each one finishes.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

APP_JS = Path(__file__).resolve().parent.parent / "static" / "app.js"


def _browser():
    for name in ("msedge", "chrome", "chromium", "chromium-browser", "google-chrome"):
        if shutil.which(name):
            return shutil.which(name)
    for root in ("ProgramFiles", "ProgramFiles(x86)"):
        for exe in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
            path = Path(os.environ.get(root, "")) / exe
            if root in os.environ and path.is_file():
                return str(path)
    return None


SCRIPT = r"""
var requests = [];
window.fetch = function (url) {
    return new Promise(function (resolve) { requests.push({url: url, resolve: resolve}); });
};
function tick(ms) { return new Promise(function (done) { setTimeout(done, ms || 0); }); }
function answer(body, ok) {
    requests[requests.length - 1].resolve({ok: ok !== false, json: function () { return Promise.resolve(body); }});
    return tick();
}
function page(number, pages, names) {
    return {items: names.map(function (n) { return {id: n, name: n}; }),
            total: pages * names.length, page: number, page_size: 50, pages: pages};
}
function $(selector) { return document.querySelector(selector); }
function query() { return requests[requests.length - 1].url.split('?')[1]; }
function change(node, value) { node.value = value; node.dispatchEvent(new Event('change')); }

(async function () {
    var out = {};
    var list = ui.list($('#list'), {
        url: '/items',
        columns: [{label: 'Name', key: 'name', sort: 'name'}],
        filters: [{name: 'status', label: 'Status', options: [{value: 'failed', label: 'Failed'}]}],
        search: 'Search',
        rowId: function (item) { return item.id; }
    });
    out.loading = $('tbody').textContent;
    await answer(page(1, 3, ['<img src=x>', 'b']));
    out.markup = !!$('tbody img');
    out.firstCell = $('tbody td:nth-child(2)').textContent;

    change($('select[aria-label=Status]'), 'failed');
    await answer(page(1, 3, ['a', 'b']));
    $('th button').click();
    await answer(page(1, 3, ['a', 'b']));
    $('[type=search]').value = 'x y';
    $('[type=search]').dispatchEvent(new Event('input'));
    await tick(400);
    await answer(page(1, 3, ['a', 'b']));
    $('[aria-label="page 2"]').click();
    await answer(page(2, 3, ['c', 'd']));
    $('tbody input').click();

    var before = requests.length;
    list.refresh();
    list.refresh();
    out.inFlight = requests.length - before;
    await answer(page(2, 3, ['c', 'd']));
    await answer(page(2, 3, ['c', 'd']));
    out.kept = query();
    out.selected = list.selected();
    out.checked = $('tbody input').checked;

    list.refresh();
    await answer({message: 'Invalid sort'}, false);
    out.error = $('[role=alert]').textContent;
    out.rowsAfterError = document.querySelectorAll('tbody input').length;

    list.refresh();
    await answer({items: [], total: 1, page: 2, page_size: 50, pages: 1});
    out.clamped = query();
    await answer({items: [], total: 0, page: 1, page_size: 50, pages: 1});
    out.empty = $('tbody').textContent;
    out.errorHidden = $('[role=alert]').classList.contains('d-none');
    $('#out').textContent = JSON.stringify(out);
})().catch(function (error) { $('#out').textContent = JSON.stringify({crash: String(error.stack)}); });
"""


@pytest.mark.skipif(_browser() is None, reason="no Chromium-based browser installed")
def test_list_keeps_its_state_and_shows_each_state(tmp_path):
    harness = tmp_path / "list.html"
    harness.write_text(
        f'<!doctype html><meta charset="utf-8"><script src="{APP_JS.as_uri()}"></script>'
        f'<div id="list"></div><pre id="out"></pre><script>{SCRIPT}</script>',
        encoding="utf-8",
    )
    dom = subprocess.run(
        [_browser(), "--headless", "--disable-gpu", "--no-first-run", "--allow-file-access-from-files",
         f"--user-data-dir={tmp_path / 'profile'}", "--virtual-time-budget=5000", "--dump-dom",
         harness.as_uri()],
        capture_output=True, encoding="utf-8", timeout=60, check=True,
    ).stdout
    match = re.search(r'<pre id="out">(.+?)</pre>', dom, re.DOTALL)
    assert match, dom
    out = json.loads(match[1].replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))

    assert "crash" not in out, out["crash"]
    assert out["loading"] == "Loading..."
    assert out["firstCell"] == "<img src=x>" and not out["markup"]
    assert out["inFlight"] == 1
    assert out["kept"] == "page=2&page_size=50&search=x+y&sort=name&status=failed"
    assert out["selected"] == ["c"] and out["checked"]
    assert out["error"] == "Invalid sort" and out["rowsAfterError"] == 2
    assert out["clamped"].startswith("page=1&")
    assert out["empty"] == "No items found." and out["errorHidden"]

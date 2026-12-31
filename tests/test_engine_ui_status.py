"""The ``ui.status`` adaptive status component (Requirements 27.1, 27.2, 27.3).

**Validates: Requirements 27.1, 27.2, 27.3**

Run in a headless browser; skipped where no Chromium-based browser is installed.
"""

import json
import re
import subprocess

import pytest

from test_engine_ui_list import APP_JS, _browser

SCRIPT = r"""
var out = {};
function add(node) { document.body.append(node); return node; }
function texts(node, selector) {
    return Array.from(node.querySelectorAll(selector), function (n) { return n.textContent; });
}

var badges = add(ui.status({badges: [
    {hostname: 'fw1', friendly_name: '<img src=x>', status: 'failed', error_message: 'timed out'},
    {device: 'fw2', status: 'success', note: 'route 10.0.0.0/8'}
]}));
out.badges = texts(badges, '.badge');
out.tip = badges.querySelector('.badge').title;
out.manual = texts(badges, 'small');
out.markup = !!badges.querySelector('img');

var picked = [];
var counts = add(ui.status({counts: {succeeded: 3, failed: 1, pending: 0, waiting: 0, cancelled: 0}},
    {id: '10.0.0.1', onSelect: function (category) { picked.push(category); }}));
out.counts = texts(counts, 'button');
out.widths = Array.from(counts.querySelectorAll('.progress-stacked > .progress'), function (n) { return n.style.width; });
out.perDevice = counts.querySelectorAll('span.badge').length;
counts.querySelectorAll('button')[1].click();
out.picked = picked;
out.focusKey = counts.querySelector('button').getAttribute('data-focus');

out.plain = add(ui.status({counts: {waiting: 2}})).querySelectorAll('button').length;
out.empty = [ui.status({badges: []}).textContent, ui.status({counts: {failed: 0}}, {empty: 'No IPs'}).textContent];
document.getElementById('out').textContent = JSON.stringify(out);
"""


@pytest.mark.skipif(_browser() is None, reason="no Chromium-based browser installed")
def test_status_draws_badges_or_counts(tmp_path):
    harness = tmp_path / "status.html"
    harness.write_text(
        f'<!doctype html><meta charset="utf-8"><script src="{APP_JS.as_uri()}"></script>'
        f'<body><pre id="out"></pre><script>{SCRIPT}</script>',
        encoding="utf-8",
    )
    dom = subprocess.run(
        [_browser(), "--headless", "--disable-gpu", "--no-first-run", "--allow-file-access-from-files",
         f"--user-data-dir={tmp_path / 'profile'}", "--virtual-time-budget=2000", "--dump-dom",
         harness.as_uri()],
        capture_output=True, encoding="utf-8", timeout=60, check=True,
    ).stdout
    match = re.search(r'<pre id="out">(.+?)</pre>', dom, re.DOTALL)
    assert match, dom
    out = json.loads(match[1].replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))

    assert out["badges"] == ["<img src=x>: failed", "fw2: success"] and not out["markup"]
    assert out["tip"] == "timed out"
    assert out["manual"] == ["Already blocked by a manual route"]
    assert out["counts"] == ["Succeeded: 3", "Failed: 1"]
    assert out["widths"] == ["75%", "25%"] and out["perDevice"] == 0
    assert out["picked"] == ["failed"]
    assert out["focusKey"] == "status 10.0.0.1 succeeded"
    assert out["plain"] == 0
    assert out["empty"] == ["No devices", "No IPs"]


LABELS = r"""
document.addEventListener('DOMContentLoaded', function () {
    var labels = Array.from(document.querySelectorAll('label'), function (l) {
        return l.control ? l.control.name : null;
    });
    document.getElementById('out').textContent = JSON.stringify(labels);
});
"""


@pytest.mark.skipif(_browser() is None, reason="no Chromium-based browser installed")
def test_labels_are_linked_to_the_field_that_follows(tmp_path):
    harness = tmp_path / "labels.html"
    harness.write_text(
        f'<!doctype html><meta charset="utf-8"><script src="{APP_JS.as_uri()}"></script><body>'
        '<div><label class="form-label">A</label><input name="a"></div>'
        '<div><label class="form-label">B</label><div class="input-group"><input name="b"></div></div>'
        '<div><label class="form-label">Group</label><div><input type="radio" name="c"></div></div>'
        f'<pre id="out"></pre><script>{LABELS}</script>',
        encoding="utf-8",
    )
    dom = subprocess.run(
        [_browser(), "--headless", "--disable-gpu", "--no-first-run", "--allow-file-access-from-files",
         f"--user-data-dir={tmp_path / 'profile'}", "--virtual-time-budget=2000", "--dump-dom",
         harness.as_uri()],
        capture_output=True, encoding="utf-8", timeout=60, check=True,
    ).stdout
    match = re.search(r'<pre id="out">(.+?)</pre>', dom, re.DOTALL)
    assert match, dom
    assert json.loads(match[1]) == ["a", "b", None]

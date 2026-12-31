"""The bulk add check in the browser agrees with the server (found in task 34.2).

A line the browser passes and the server rejects fails the whole batch, although
the confirmation promises that invalid lines are skipped.
"""
import json
import re
import subprocess
from pathlib import Path

import pytest

from services.blocklist_service import BlocklistService
from test_engine_ui_list import _browser

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "dashboard.html"
SAMPLES = [
    "203.0.113.5", "203.0.113.0/24", "2001:db8::1", "2001:db8::/32", "::ffff:192.0.2.1",
    "999.1.1.1", "256.0.0.1", "1.2.3", "1.2.3.4/33", "0.0.0.0/0", "010.0.0.1", "1.2.3.4/",
    "2001:db8::/129", "fe80::1%eth0", ":::", "1:2:3", "abc", "1.2.3.4/24/1",
]


@pytest.mark.skipif(_browser() is None, reason="no Chromium-based browser installed")
def test_bulk_check_agrees_with_server(tmp_path):
    source = TEMPLATE.read_text(encoding="utf-8")
    function = re.search(r"function isValidIPorCIDR\(s\) \{.*?\n    \}\n", source, re.DOTALL)[0]
    page = tmp_path / "check.html"
    page.write_text(
        f"<body><pre id=out></pre><script>{function}"
        f"document.getElementById('out').textContent = "
        f"JSON.stringify({json.dumps(SAMPLES)}.map(isValidIPorCIDR));</script></body>",
        encoding="utf-8")
    dom = subprocess.run(
        [_browser(), "--headless", "--disable-gpu", "--no-first-run",
         f"--user-data-dir={tmp_path / 'profile'}", "--dump-dom", page.as_uri()],
        capture_output=True, encoding="utf-8", errors="replace", timeout=60, check=True,
    ).stdout
    browser = json.loads(re.search(r'<pre id="out">(.+?)</pre>', dom)[1])
    server = BlocklistService(db_path=str(tmp_path / "unused.db"))
    expected = [server.validate_ip(sample)[0] for sample in SAMPLES]
    assert dict(zip(SAMPLES, browser)) == dict(zip(SAMPLES, expected))

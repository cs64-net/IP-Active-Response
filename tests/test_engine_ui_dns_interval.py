"""A DNS refresh interval in minutes is not held to the minimum of 30 seconds (task 34.2)."""
import re
import subprocess
from pathlib import Path

import pytest

from test_engine_ui_list import _browser

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "dns_blocks.html"


@pytest.mark.skipif(_browser() is None, reason="no Chromium-based browser installed")
def test_minimum_follows_the_unit(tmp_path):
    source = TEMPLATE.read_text(encoding="utf-8")
    block = re.search(r"function syncMinInterval\(select\) \{.*?\n    \}\n"
                      r"    document\.querySelectorAll.*?\n    \}\);\n", source, re.DOTALL)[0]
    page = tmp_path / "check.html"
    page.write_text(
        "<body><form><input type=number name=refresh_interval value=5 min=30>"
        "<select name=refresh_unit><option value=seconds>s</option><option value=minutes>m</option></select>"
        f"</form><pre id=out></pre><script>{block}"
        "var f = document.forms[0], unit = f.elements['refresh_unit'], seen = [];"
        "['minutes', 'seconds'].forEach(function(v) { unit.value = v;"
        " unit.dispatchEvent(new Event('change')); seen.push(f.checkValidity()); });"
        "document.getElementById('out').textContent = seen.join(' ');</script></body>",
        encoding="utf-8")
    dom = subprocess.run(
        [_browser(), "--headless", "--disable-gpu", "--no-first-run",
         f"--user-data-dir={tmp_path / 'profile'}", "--dump-dom", page.as_uri()],
        capture_output=True, encoding="utf-8", errors="replace", timeout=60, check=True,
    ).stdout
    assert '<pre id="out">true false</pre>' in dom, dom[-500:]
    assert "syncMinInterval(form.elements['refresh_unit'])" in source  # edit dialog

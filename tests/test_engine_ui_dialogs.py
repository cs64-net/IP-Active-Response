"""Dialogs in place of native popups (Requirements 26.5, 26.7, 26.8).

**Validates: Requirements 26.5, 26.7, 26.8**

The browser behaviour itself is checked by hand; these tests read the template
sources and one rendered page.
"""

import re
from html.parser import HTMLParser
from pathlib import Path

from conftest import login
from database import get_db

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = sorted(p for p in (ROOT / "templates").rglob("*") if p.suffix in (".html", ".js"))
# `alert(`, `confirm(`, `prompt(`, bare or on `window`; not `ui.confirm(`.
NATIVE = re.compile(r"(?:(?<![\w.$-])|\bwindow\.)(?:alert|confirm|prompt)\s*\(")


def test_no_template_uses_a_native_popup():
    found = [
        f"{path.name}:{number}: {line.strip()}"
        for path in TEMPLATES
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if NATIVE.search(line)
    ]
    assert not found, "\n".join(found)


def test_every_script_confirmation_stops_on_cancel():
    for path in TEMPLATES:
        source = path.read_text(encoding="utf-8")
        for match in re.finditer(r"ui\.confirm\(", source):
            assert re.search(r"\.then\(function\s*\(ok\)\s*\{\s*if \(!ok\) return;",
                             source[match.end():match.end() + 500]), path.name


def test_dialog_helpers_never_read_values_as_markup():
    source = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|html:\s*true", source)


def test_stored_name_reaches_the_confirmation_as_text(client):
    name = """x"'><img src=y onerror=alert(1)>"""
    login(client)
    with get_db() as conn:
        instance_id = conn.execute(
            "INSERT INTO honeypot_instances (name, ip_address, token_hash, token_prefix) VALUES (?, '192.0.2.9', 'h', 'p')",
            (name,),
        ).lastrowid
    try:
        page = client.get("/honeypot").get_data(as_text=True)
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM honeypot_instances WHERE id = ?", (instance_id,))

    tags = []
    parser = HTMLParser()
    parser.handle_starttag = lambda tag, attrs: tags.append((tag, dict(attrs)))
    parser.feed(page)
    questions = [a["data-confirm"] for _, a in tags if "data-confirm" in a]
    assert any(q.startswith(f"Delete instance {name}? ") for q in questions)
    assert not any(tag == "img" and a.get("src") == "y" for tag, a in tags)

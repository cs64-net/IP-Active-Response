"""Preview and confirmation in the Subscription forms (Requirement 23).

**Validates: Requirements 23.1, 23.3, 23.4, 23.5, 23.6, 23.10**

The browser behaviour itself is checked by hand; these tests read the rendered
pages and the shared script.
"""

from html.parser import HTMLParser
from pathlib import Path

from conftest import login

APP_JS = (Path(__file__).resolve().parent.parent / "static" / "app.js").read_text(encoding="utf-8")


def forms(client, url):
    """Return the page and ``(form attributes, field names)`` of each form."""
    page = client.get(url).get_data(as_text=True)
    found = []

    def start(tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            found.append((attrs, set()))
        elif tag in ("input", "select") and found and attrs.get("name"):
            found[-1][1].add(attrs["name"])

    parser = HTMLParser()
    parser.handle_starttag = start
    parser.feed(page)
    return page, found


def test_every_feed_create_and_url_edit_form_is_previewed(client):
    login(client)
    page, found = forms(client, "/feeds")
    adds = [f for f in found if f[0].get("action") == "/feeds/add"]
    assert len(adds) > 1  # the manual form and the presets
    for attrs, fields in adds:
        assert attrs["data-preview"] == "/feeds/preview" and {"name", "url"} <= fields
    [(edit, fields)] = [f for f in found if "data-preview-field" in f[0]]
    assert edit["data-preview"] == "/feeds/preview" and edit["data-preview-field"] == "url"
    assert {"id", "name", "url"} <= fields
    assert "Large Feed Warning" not in page and "ipCountWarning" not in page


def test_dns_and_geo_forms_are_previewed(client):
    login(client)
    page, found = forms(client, "/dns-blocks")
    [(add, fields)] = [f for f in found if f[0].get("action") == "/dns-blocks/add"]
    assert add["data-preview"] == "/dns-blocks/preview" and {"domain", "dns_server"} <= fields
    assert "geoIpCountWarning" not in page
    # Enabling a country comes only after a confirmed preview
    handler = page[page.index('ui.previewConfirm("/geo-blocks/preview"'):]
    assert handler.index("if (!ok)") < handler.index("doGeoEnable(control, body, card)")
    assert page.count("doGeoEnable(") == 2  # the definition and that call


def test_the_dialog_shows_the_count_warning_limits_and_devices():
    for part in ("data.count", "data.warn", "data.limits", "data.devices_over", "data.errors",
                 "may affect device performance", "hard entry limits"):
        assert part in APP_JS


def test_a_failed_or_cancelled_preview_submits_nothing():
    assert "if (!data.success) throw new Error(data.message" in APP_JS
    assert "toast('Preview failed: ' + error.message" in APP_JS
    handler = APP_JS[APP_JS.index("form.getAttribute('data-preview')"):]
    assert handler.index("event.preventDefault()") < handler.index("previewConfirm(url")
    assert handler.index("if (!ok)") < handler.index("form.requestSubmit(button)")

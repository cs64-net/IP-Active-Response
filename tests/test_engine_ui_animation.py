"""Entrance_Animation, reduced motion (Requirements 26.9 to 26.11) and the Admin's
animation switch, which is off by default.

**Validates: Requirements 26.9, 26.10, 26.11**

Static checks of the shared files. How the motion looks, and the reduced motion
setting of a real browser, are checked by hand.
"""
import re
from pathlib import Path

from conftest import login
from database import get_db

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "static" / "app.css").read_text(encoding="utf-8")
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")


def test_the_animation_is_defined_in_app_css_only():
    assert "@keyframes fadeInUp" in CSS
    # `forwards` would leave a transform behind and trap modals inside a block.
    assert re.search(r"\.fade-in-up \{\s*animation: fadeInUp [\d.]+s ease backwards;\s*\}", CSS)
    for template in (p for p in (ROOT / "templates").rglob("*") if p.is_file()):
        text = template.read_text(encoding="utf-8")
        assert not re.search(r"fadeInUp|fade-in-up", text), template.name


def test_app_js_adds_the_class_on_first_load_and_tab_show_only():
    assert "addEventListener('DOMContentLoaded'" in JS
    assert "addEventListener('shown.bs.tab'" in JS
    assert JS.count("classList.add('fade-in-up')") == 1
    # The definition, the first load and the tab show. Polling never calls it.
    assert len(re.findall(r"\benter\(", JS)) == 3
    assert "classList.remove('fade-in-up')" in JS


def test_reduced_motion_rule():
    rule = CSS[CSS.index("@media (prefers-reduced-motion: reduce)"):]
    for declaration in (
        "*, *::before, *::after",
        "animation-duration: 0.01ms !important",
        "animation-delay: 0s !important",
        "animation-iteration-count: 1 !important",
        "transition-duration: 0.01ms !important",
        ".card:hover { transform: none !important; }",
    ):
        assert declaration in rule


def test_off_stops_animations_transitions_and_hover_movement_but_not_spinners():
    for rule in (
        'html[data-animations="off"] *:not(.spinner-border, .spinner-grow, .btn-spinner),',
        "animation: none !important;",
        "transition: none !important;",
        ":is(.card, .device-card, .wizard-type-card, .btn-login, .hp-svc):hover {",
        ":is(.welcome-feature, .welcome-cta) { opacity: 1 !important; }",
    ):
        assert rule in CSS
    # No entrance class without the switch: its animationend would never fire
    assert "getAttribute('data-animations') !== 'on') return;" in JS


def test_animations_are_off_until_an_admin_turns_them_on(client):
    def attribute(url):
        return re.search(r'<html[^>]* data-animations="(\w+)"',
                         client.get(url).get_data(as_text=True)).group(1)

    def entries():
        with get_db() as conn:
            return [row[0] for row in conn.execute(
                "SELECT action FROM audit_log WHERE action LIKE 'Turned animations%' ORDER BY id")]

    assert attribute("/login") == "off"
    csrf = login(client)
    assert attribute("/settings/general") == "off"
    before = len(entries())
    try:
        for _ in range(2):  # saving the same value again is not a change
            response = client.post("/settings/animations",
                                   data={"animations_enabled": "1", "csrf_token": csrf})
        assert response.location == "/settings/general"
        assert attribute("/settings/general") == "on"
    finally:
        client.post("/settings/animations", data={"csrf_token": csrf})
    assert attribute("/settings/general") == "off"
    assert entries()[before:] == ["Turned animations on", "Turned animations off"]

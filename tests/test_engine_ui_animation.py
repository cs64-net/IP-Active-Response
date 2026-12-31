"""Entrance_Animation and reduced motion (Requirements 26.9 to 26.11).

**Validates: Requirements 26.9, 26.10, 26.11**

Static checks of the shared files. How the motion looks, and the reduced motion
setting of a real browser, are checked by hand.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "static" / "app.css").read_text(encoding="utf-8")
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")


def test_the_animation_is_defined_in_app_css_only():
    assert "@keyframes fadeInUp" in CSS
    # `forwards` would leave a transform behind and trap modals inside a block.
    assert re.search(r"\.fade-in-up \{\s*animation: fadeInUp [\d.]+s ease backwards;\s*\}", CSS)
    for template in (ROOT / "templates").iterdir():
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

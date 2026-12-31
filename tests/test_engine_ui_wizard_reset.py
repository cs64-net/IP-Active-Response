"""Closing the Add Device wizard resets its checkboxes too (V-11, found in task 34.2)."""
import re
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "devices.html"


def test_every_wizard_checkbox_is_reset_on_close():
    source = TEMPLATE.read_text(encoding="utf-8")
    dialog = source[source.index('id="addDeviceModal"'):source.index('id="wiz-finish-btn"')]
    boxes = re.findall(r'type="checkbox" id="([^"]+)"', dialog)
    handler = source[source.index("wizardModal.addEventListener('hidden.bs.modal'"):]
    handler = handler[:handler.index("=== Edit Device Modal")]

    assert boxes
    assert [box for box in boxes if f"'{box}'" not in handler] == []
    assert "box.checked = box.defaultChecked" in handler

"""A pfSense device's object name can be seen and changed in the Web UI (task 34.2).

**Validates: Requirements 20.9**
"""
import re

from conftest import login
from engine_fakes import add_device, make_db


def test_edit_dialog_and_card_show_the_pfsense_alias(client, tmp_path, monkeypatch):
    login(client)  # in the app's database, before the test one replaces it
    db = make_db(tmp_path, monkeypatch)
    device = add_device(db, "pfsense", block_method="floating_rule", group_name="lab_block")

    page = client.get("/devices").get_data(as_text=True)

    dialog = page[page.index(f'id="editModal{device}"'):page.index(f'id="removeModal{device}"')]
    assert re.search(r'name="group_name" value="lab_block"', dialog)
    assert "Alias: <code>lab_block</code>" in page

"""read_block_state against fake route and alias pages (E-59, E-25)."""

import pytest

from clients.errors import DeviceError
from clients.null_routes import parse_destination
from tests.fake_routes import FakePfSense, PfRoute
from tests.test_client_pfsense import (APPLY_BOX, REAL_EDIT, REAL_LIST, TOKEN, FakeAliases,
                                       _Response, alias)

LIST, EDIT = "firewall_aliases.php", "firewall_aliases_edit.php"


class FakeBoth(FakeAliases):
    """The alias pages of FakeAliases plus the routes page of FakePfSense."""

    def __init__(self, *aliases, routes=()):
        super().__init__(*aliases)
        self.router = FakePfSense(*routes)

    def get(self, path):
        if path == "system_routes.php" and path not in self.break_get:
            return _Response(self.router.get(path))
        return super().get(path)


def read(monkeypatch, device):
    return device.install(monkeypatch).read_block_state()


def test_reads_routes_and_alias(monkeypatch):
    device = FakeBoth(alias("10.0.0.1/32", "2001:db8::1/128"),
                      routes=[PfRoute("10.0.0.2/32", descr="SOC IP Blocker - blocked x")])

    table, entries, unapplied = read(monkeypatch, device)

    assert [r.owned for r in table.at(parse_destination("10.0.0.2/32"))] == [True]
    assert entries == {"10.0.0.1/32", "2001:db8::1/128"} and not unapplied
    assert device.posts == []


def test_reads_the_real_alias_markup(monkeypatch):
    device = FakeBoth()
    device.break_get[LIST] = _Response(TOKEN + REAL_LIST)
    device.break_get[EDIT] = _Response(TOKEN + REAL_EDIT)

    assert read(monkeypatch, device)[1] == {"10.0.1.50/32", "10.0.2.50/32"}


@pytest.mark.parametrize("aliases", [[], [alias("192.0.2.1/32", name="admin_hosts")],
                                     [alias()]])
def test_missing_or_empty_alias_has_no_entries(monkeypatch, aliases):
    assert read(monkeypatch, FakeBoth(*aliases))[1] == set()


def test_pending_apply_box_is_reported(monkeypatch):
    device = FakeBoth(alias("10.0.0.1/32"))
    device.dirty = True
    assert APPLY_BOX in device._list().text
    assert read(monkeypatch, device)[2] is True


def _cut(text, marker):
    return text[:text.index(marker)]


@pytest.mark.parametrize("path,page", [
    (LIST, TOKEN + _cut(REAL_LIST, "</table>")),
    (LIST, TOKEN + _cut(REAL_LIST, "10.0.1.50")),
    (LIST, TOKEN + "<html>unexpected</html>"),
    (LIST, ""),
    (EDIT, TOKEN + _cut(REAL_EDIT, "</form>")),
    (EDIT, TOKEN + _cut(REAL_EDIT, "10.0.2.50")),
    (EDIT, TOKEN + _cut(REAL_EDIT, '<input class="form-control" name="address0"') + "</form>"),
    (EDIT, TOKEN + REAL_EDIT.replace('value="soc_blocklist"', 'value="other"')),
    (EDIT, ""),
    ("system_routes.php", TOKEN + "<table><tr><th>Network</th>"),
])
def test_e25_truncated_or_unparseable_page_raises(monkeypatch, path, page):
    device = FakeBoth(alias("10.0.0.1/32"))
    device.break_get[path] = _Response(page)

    with pytest.raises(DeviceError):
        read(monkeypatch, device)

    assert device.posts == []

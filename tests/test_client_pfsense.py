"""pfSense alias paths (E-25, E-28). Only requests.Session is replaced.

The fake pages follow the markup of firewall_aliases.php and
firewall_aliases_edit.php as read from a real pfSense.
"""

import html
from pathlib import Path

import pytest
import requests

import clients.pfsense_client as module
from clients.errors import DeviceError
from clients.pfsense_client import PfSenseError

NAME = "soc_blocklist"
TOKEN = "<input type='hidden' name='__csrf_magic' value=\"token\" />"
LOGIN = TOKEN + '<input name="usernamefld"><input name="passwordfld">'
APPLY_BOX = ('<div class="alert alert-warning clearfix"><form method="post">'
             '<button type="submit" name="apply">Apply Changes</button></form></div>')
APPLIED = '<div class="alert alert-success clearfix">The changes have been applied.</div>'


class _Response:
    def __init__(self, text, status=200):
        self.text, self.status_code = text, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code}", response=self)


def rules_page(*names):
    """Inbound and outbound rules for each alias, marked up as pfSense does."""
    rows = []
    for name in names:
        shown = name.replace("_", "_<wbr>")
        link = f'<a data-content="&lt;td&gt;" href="#">\n\t{shown}\t</a>'
        for direction, source, destination in (("Inbound", link, "*"), ("Outbound", "*", link)):
            rows.append(f"<tr><td>{source}</td><td>{destination}</td>"
                        f"<td>SOC IP Blocker \u2014 {direction} block ({name})</td>"
                        f'<td><a href="?act=del&amp;if=FloatingRules&amp;id={len(rows)}">x</a></td></tr>')
    return "<table>" + "".join(rows) + "</table>"


class FakeAliases:
    def __init__(self, *aliases):
        self.aliases = [dict(a) for a in aliases]
        self.posts = []
        self.dirty = self.apply_fails = self.reject = False
        self.break_get = {}     # path prefix -> exception or _Response
        self.keep = None        # silently keep only this many entries on save
        self.rules = rules_page(NAME)

    def install(self, monkeypatch):
        device = self

        class Session:
            verify = True

            def get(self, url, **kwargs):
                return device.get(url.split("/", 3)[3])

            def post(self, url, data, **kwargs):
                return device.post(url.split("/", 3)[3], data)

        monkeypatch.setattr(module.requests, "Session", Session)
        return module.PfSenseClient("pfsense.invalid", "admin", "placeholder",
                                    block_method="floating_rule", alias_name=NAME)

    def entries(self, name=NAME):
        return next(a["entries"] for a in self.aliases if a["name"] == name)

    def alias_posts(self):
        return [p for p in self.posts if "save" in p or "act" in p]

    def _list(self, message=""):
        if self.dirty:
            message += APPLY_BOX
        rows = "".join(f"""<tr>
            <td ondblclick="document.location='firewall_aliases_edit.php?id={i}';">
                {a['name']}  </td><td>Network(s)</td><td>{', '.join(a['entries'])}</td><td></td>
            <td><a title="Edit alias" href="firewall_aliases_edit.php?id={i}"></a>
                <a title="Delete alias" href="?act=del&amp;tab=ip&amp;id={i}" usepost></a></td>
            </tr>""" for i, a in enumerate(self.aliases))
        return _Response(
            f'{TOKEN}{message}<table class="table"><thead><tr><th>Name</th><th>Type</th>'
            f"<th>Values</th><th>Description</th><th>Actions</th></tr></thead><tbody>{rows}"
            "</tbody></table>")

    def _form(self, alias):
        rows = ""
        for i, entry in enumerate(alias["entries"] or [""]):
            addr, _, mask = entry.partition("/")
            options = "".join(f'<option value="{m}"{" selected" if str(m) == mask else ""}>{m}'
                              "</option>" for m in range(128, 0, -1))
            rows += (f'<input name="address{i}" type="text" value="{addr}">'
                     f'<select name="address_subnet{i}">{options}</select>'
                     f'<input name="detail{i}" type="text" value="{html.escape(alias.get("detail", ""))}">')
        return _Response(
            f'{TOKEN}<form method="post"><input name="name" type="text" value="{alias["name"]}">'
            f'<input name="descr" value="d"><select name="type">'
            f'<option value="{alias.get("type", "network")}" selected>t</option></select>{rows}</form>')

    def get(self, path):
        for prefix, broken in self.break_get.items():
            if path.startswith(prefix):
                if isinstance(broken, Exception):
                    raise broken
                return broken
        if path == "index.php":
            return _Response(LOGIN)
        if path == "firewall_aliases.php":
            return self._list()
        if path.startswith("firewall_rules.php"):
            return _Response(TOKEN + self.rules)
        if "?id=" in path:
            return self._form(self.aliases[int(path.split("=")[1])])
        return self._form({"name": "", "entries": []})

    def post(self, path, data):
        if path == "index.php":
            return _Response(TOKEN + "Dashboard")
        self.posts.append(data)
        if path.startswith("firewall_rules_edit.php"):
            return _Response(TOKEN + self.rules)
        if "apply" in data:
            if self.apply_fails:
                return self._list()
            self.dirty = False
            return self._list(APPLIED)
        if data.get("act") == "del":
            del self.aliases[int(data["id"])]
            self.dirty = True
            return self._list()
        if self.reject:
            return _Response(TOKEN + '<div class="alert alert-danger input-errors"><ul>'
                             "<li>Not a valid address</li></ul></div>")
        entries = []
        i = 0
        while f"address{i}" in data:
            for item in data[f"address{i}"].split():
                mask = data.get(f"address_subnet{i}")
                entries.append(item if "/" in item or not mask else f"{item}/{mask}")
            i += 1
        entries = entries[:self.keep]
        if "id" in data:
            self.aliases[int(data["id"])]["entries"] = entries
        else:
            self.aliases.append({"name": data["name"], "entries": entries})
        self.dirty = True
        return self._list()


def alias(*entries, name=NAME, **extra):
    return {"name": name, "entries": list(entries), **extra}


def test_reads_entries_with_masks_of_the_named_alias_only(monkeypatch):
    # an alias listed first, and one whose name contains ours, must not be picked
    device = FakeAliases(alias("192.0.2.1/32", name="admin_hosts"),
                         alias("192.0.2.2/32", name=NAME + "_old"),
                         alias("10.0.1.50/32", "10.0.0.0/24", "2001:db8::1/128"))
    client = device.install(monkeypatch)
    assert client.get_alias_entries(NAME) == {"10.0.1.50/32", "10.0.0.0/24", "2001:db8::1/128"}


@pytest.mark.parametrize("path,broken", [
    ("firewall_aliases.php", requests.exceptions.ReadTimeout("slow")),
    ("firewall_aliases.php", _Response("error", 500)),
    ("firewall_aliases.php", _Response("<html>unexpected</html>")),
    ("firewall_aliases.php", _Response(LOGIN)),
    ("firewall_aliases_edit.php", requests.exceptions.ConnectionError("reset")),
    ("firewall_aliases_edit.php", _Response("<html>unexpected</html>")),
])
@pytest.mark.parametrize("call", ["add_rules_bulk", "remove_rules_bulk"])
def test_e25_failed_read_raises_and_writes_nothing(monkeypatch, path, broken, call):
    device = FakeAliases(alias("10.0.1.50/32", "10.0.2.50/32"))
    client = device.install(monkeypatch)
    device.break_get[path] = broken
    with pytest.raises(DeviceError):
        getattr(client, call)(["10.0.1.50"])
    with pytest.raises(PfSenseError):
        client.ensure_alias_exists(NAME, ["198.51.100.1"])
    assert device.posts == []


def test_e25_missing_alias_is_created_on_add_and_skipped_on_remove(monkeypatch):
    device = FakeAliases(alias("192.0.2.1/32", name="admin_hosts"))
    client = device.install(monkeypatch)
    assert client.remove_rules_bulk(["10.0.0.1"])["skipped"] == ["10.0.0.1"]
    assert device.posts == []
    assert client.add_rules_bulk(["10.0.0.1", "2001:db8::1"])["success"] == [
        "10.0.0.1", "2001:db8::1"]
    assert device.entries() == ["10.0.0.1/32", "2001:db8::1/128"]  # not /32 for IPv6
    assert device.entries("admin_hosts") == ["192.0.2.1/32"]


def test_e28_entries_differing_only_in_mask_are_independent(monkeypatch):
    device = FakeAliases(alias("10.0.0.0/24"))
    client = device.install(monkeypatch)
    assert client.add_rules_bulk(["10.0.0.0"])["success"] == ["10.0.0.0"]
    assert device.entries() == ["10.0.0.0/24", "10.0.0.0/32"]
    assert client.remove_rules_bulk(["10.0.0.0/32"])["success"] == ["10.0.0.0/32"]
    assert device.entries() == ["10.0.0.0/24"]
    assert client.remove_rules_bulk(["10.0.0.0"])["skipped"] == ["10.0.0.0"]


def test_present_entry_is_skipped_and_descriptions_survive_a_save(monkeypatch):
    device = FakeAliases(alias("10.0.0.1/32", detail="ticket 7"))
    client = device.install(monkeypatch)
    assert client.add_rules_bulk(["10.0.0.1/32"])["skipped"] == ["10.0.0.1/32"]
    assert device.posts == []
    client.add_rules_bulk(["10.0.0.2"])
    assert device.alias_posts()[0]["detail0"] == "ticket 7"


@pytest.mark.parametrize("fault", ["apply_fails", "reject", "keep"])
def test_failed_apply_rejected_or_truncated_save_is_a_failure(monkeypatch, fault):
    device = FakeAliases(alias("10.0.0.1/32"))
    client = device.install(monkeypatch)
    setattr(device, fault, 1 if fault == "keep" else True)
    with pytest.raises(DeviceError) as failure:
        client.add_rules_bulk(["10.0.0.2"])
    assert failure.value.kind == "rejected"
    with pytest.raises(PfSenseError):
        client.ensure_alias_exists(NAME, ["10.0.0.3", "10.0.0.4"])


def test_retry_applies_a_change_left_pending_by_a_failed_apply(monkeypatch):
    device = FakeAliases(alias())
    client = device.install(monkeypatch)
    device.apply_fails = True
    with pytest.raises(DeviceError):
        client.add_rules_bulk(["10.0.0.2"])
    device.apply_fails = False
    assert client.add_rules_bulk(["10.0.0.2"])["skipped"] == ["10.0.0.2"]
    assert not device.dirty


def test_long_list_fits_in_php_input_limit(monkeypatch):
    device = FakeAliases(alias())
    client = device.install(monkeypatch)
    ips = [f"10.{i // 250}.{i % 250}.1" for i in range(2000)]
    client.ensure_alias_exists(NAME, ips)
    assert len(device.alias_posts()[0]) < 5000
    assert len(device.entries()) == 2000
    with pytest.raises(PfSenseError):
        client.ensure_alias_exists(NAME, [f"10.{i // 250}.{i % 250}.2" for i in range(5001)])
    assert len(device.entries()) == 2000


def test_url_alias_of_the_same_name_is_not_overwritten(monkeypatch):
    device = FakeAliases(alias("10.0.0.1/32", type="urltable"))
    client = device.install(monkeypatch)
    with pytest.raises(DeviceError) as failure:
        client.add_rules_bulk(["10.0.0.2"])
    assert failure.value.kind == "config" and device.posts == []


def test_unconfirmed_floating_rule_apply_fails_the_add(monkeypatch):
    device = FakeAliases(alias("10.0.0.1/32"))
    client = device.install(monkeypatch)
    device.rules += APPLY_BOX
    device.apply_fails = True
    with pytest.raises(DeviceError):
        client.add_rules_bulk(["10.0.0.1"])


def test_remove_alias_deletes_only_the_named_alias(monkeypatch):
    device = FakeAliases(alias("192.0.2.1/32", name="admin_hosts"), alias("10.0.0.1/32"))
    client = device.install(monkeypatch)
    assert client.remove_alias(NAME)
    assert [a["name"] for a in device.aliases] == ["admin_hosts"]
    device.break_get["firewall_aliases.php"] = _Response("<html></html>")
    with pytest.raises(PfSenseError):
        client.remove_alias(NAME)


# Markup as read from the real pfSense (CSRF token and navigation left out)
REAL_LIST = """<table class="table table-striped table-hover table-condensed sortable-theme-bootstrap" data-sortable>
<thead><tr><th>Name</th><th>Type</th><th>Values</th><th>Description</th><th>Actions</th></tr></thead>
<tbody><tr>
  <td ondblclick="document.location='firewall_aliases_edit.php?id=0';">
      soc_blocklist                      </td>
  <td nowrap ondblclick="document.location='firewall_aliases_edit.php?id=0';">
      Network(s)</td>
  <td ondblclick="document.location='firewall_aliases_edit.php?id=0';">
      10.0.1.50/32, 10.0.2.50/32</td>
  <td ondblclick="document.location='firewall_aliases_edit.php?id=0';">
      SOC IP Blocker managed alias&nbsp;                                            </td>
  <td><a class="fa-solid fa-pencil" title="Edit alias" href="firewall_aliases_edit.php?id=0"></a>
      <a class="fa-regular fa-clone" title="Copy alias" href="firewall_aliases_edit.php?dup=0" ></a>
      <a class="fa-solid fa-trash-can"   title="Delete alias" href="?act=del&amp;tab=ip&amp;id=0" usepost></a></td>
</tr></tbody></table>"""
_ROW = """<div class="form-group repeatable">
<input class="form-control" name="address{i}" id="address{i}" type="text" value="{ip}">
<span class="input-group-addon input-group-inbetween pfIpMask">/</span>
<select class="form-control pfIpMask" name="address_subnet{i}" id="address_subnet{i}">
<option value="128">128</option><option value="32" selected>32</option></select>
<input class="form-control" name="detail{i}" id="detail{i}" type="text" value="SOC blocked entry">
<button class="btn btn-warning" type="submit" value="Delete" name="deleterow{i}">Delete</button></div>"""
REAL_EDIT = (
    '<form class="form-horizontal" method="post" action="/firewall_aliases_edit.php?id=0">'
    '<input class="form-control" name="name" id="name" type="text" value="soc_blocklist">'
    '<input class="form-control" name="descr" type="text" value="SOC IP Blocker managed alias">'
    '<select class="form-control" name="type" id="type">'
    '<option value="network" selected>Network(s)</option></select>'
    + _ROW.format(i=0, ip="10.0.1.50") + _ROW.format(i=1, ip="10.0.2.50")
    + '<input name="tab" type="hidden" value="network">'
    '<input name="origname" type="hidden" value="soc_blocklist">'
    '<input name="id" type="hidden" value="0"></form>')


def test_reads_the_real_pfsense_markup(monkeypatch):
    device = FakeAliases()
    client = device.install(monkeypatch)
    device.break_get["firewall_aliases.php"] = _Response(TOKEN + REAL_LIST)
    device.break_get["firewall_aliases_edit.php?id=0"] = _Response(TOKEN + REAL_EDIT)
    assert client.get_alias_entries(NAME) == {"10.0.1.50/32", "10.0.2.50/32"}
    result = client.add_rules_bulk(["10.0.1.50", "10.0.2.50/32"])
    assert result["skipped"] == ["10.0.1.50", "10.0.2.50/32"] and device.posts == []


# Rows 0 and 1 of a real floating rules page, addresses replaced. The alias cells
# carry a popover whose data-content attribute holds a literal "<table><tr>".
REAL_RULES = (Path(__file__).parent / "fixtures" / "pfsense_floating_rules.html").read_text(
    encoding="utf-8")


def test_floating_rules_on_the_real_markup_are_found_and_not_duplicated(monkeypatch):
    own = module._own_rules(REAL_RULES, NAME)
    assert [(("Inbound block" in text), rule_id) for text, rule_id in own] == [
        (True, "0"), (False, "1")]
    device = FakeAliases()
    client = device.install(monkeypatch)
    device.rules = REAL_RULES.replace("IPv4 ", "IPv4+6 ")
    assert client.create_floating_rule(NAME) is True
    assert device.posts == []


def test_ipv4_only_floating_rules_are_widened_to_ipv6_in_place(monkeypatch):
    device = FakeAliases()
    client = device.install(monkeypatch)
    device.rules = REAL_RULES
    form = ('<select name="ipprotocol"><option value="inet" selected>IPv4</option></select>'
            '<input type="hidden" name="floating" value="floating">')
    for rule_id in ("0", "1"):
        device.break_get[f"firewall_rules_edit.php?id={rule_id}"] = _Response(TOKEN + form)
    assert client.create_floating_rule(NAME) is True
    saved = [data for data in device.posts if "ipprotocol" in data]
    assert [(d["id"], d["ipprotocol"], d["floating"]) for d in saved] == [
        ("0", "inet46", "floating"), ("1", "inet46", "floating")]

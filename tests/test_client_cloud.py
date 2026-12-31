"""Rule names and operation time limits of the Azure and GCP clients (E-29)."""
from concurrent import futures
from types import SimpleNamespace

import pytest

from clients.errors import DeviceError
from clients.rule_names import rule_names
from test_client_errors_cloud import azure, gcp

NET, HOST = "192.0.2.0/24", "192.0.2.0/32"
# The name both of the above had before the prefix was hashed
OLD_NAME = rule_names(HOST)[0]


def done():
    return SimpleNamespace(result=lambda timeout: None, done=lambda: True)


def stateful(make, *rules):
    """A client whose fake keeps the rules; *rules* are (name, source) pairs."""
    client, fake = make()
    store = {}

    def put(name, source):
        store[name] = (SimpleNamespace(
            name=name, priority=100 + len(store), source_address_prefix=source)
            if make is azure else
            SimpleNamespace(name=name, source_ranges=[source]))
        fake.rules = list(store.values())

    def delete(name):
        del store[name]
        fake.rules = list(store.values())
        return done()

    for name, source in rules:
        put(name, source)
    if make is azure:
        fake.security_rules = SimpleNamespace(
            begin_create_or_update=lambda g, n, name, rule:
                put(name, rule.source_address_prefix) or done(),
            begin_delete=lambda g, n, name: delete(name))
    else:
        fake.insert = lambda project, firewall_resource: put(
            firewall_resource.name, firewall_resource.source_ranges[0])
        fake.delete = lambda project, firewall: delete(firewall) and None

    def sources():
        return sorted(
            r.source_address_prefix if make is azure else r.source_ranges[0]
            for r in store.values())

    return client, sources


def test_e29_host_names_are_unchanged_and_prefixes_differ():
    assert rule_names("192.0.2.0")[0] == OLD_NAME
    assert rule_names(NET)[0] != OLD_NAME
    assert rule_names(NET)[1] == OLD_NAME


@pytest.mark.parametrize("make", [azure, gcp])
def test_e29_network_and_host_of_one_address_are_separate(make):
    client, sources = stateful(make)
    assert client.add_rules_bulk([NET, HOST])["success"] == [NET, HOST]
    assert client.add_rules_bulk([NET, HOST])["skipped"] == [NET, HOST]
    assert client.remove_rules_bulk([HOST])["success"] == [HOST]
    assert sources() == [NET]


@pytest.mark.parametrize("make", [azure, gcp])
def test_e29_old_name_rule_is_removed_only_if_its_source_matches(make):
    client, sources = stateful(make, (OLD_NAME, NET))
    assert client.remove_rules_bulk([HOST])["skipped"] == [HOST]
    assert sources() == [NET]
    assert client.add_rules_bulk([NET])["skipped"] == [NET]
    assert client.add_rules_bulk([HOST])["success"] == [HOST]
    assert sources() == [NET, HOST]
    assert client.remove_rules_bulk([NET, HOST])["success"] == [NET, HOST]
    assert sources() == []


def test_azure_wait_is_limited_and_unfinished_change_is_a_timeout():
    client, fake = azure()
    waits = []
    fake.security_rules.begin_create_or_update = lambda *args: SimpleNamespace(
        result=lambda timeout: waits.append(timeout), done=lambda: False)
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk([HOST])
    assert (caught.value.kind, caught.value.success, waits) == (
        "timeout", [], [300])


def test_gcp_wait_is_limited_and_expiry_is_a_timeout():
    client, fake = gcp()
    waits = []

    def result(timeout):
        waits.append(timeout)
        raise futures.TimeoutError()

    fake.insert = lambda **kwargs: SimpleNamespace(result=result)
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk([HOST])
    assert (caught.value.kind, caught.value.success, waits) == (
        "timeout", [], [300])

"""AWS WAF client: lock conflicts, listing pages and throttling (E-30)."""
import pytest
from botocore.exceptions import ClientError

from clients.aws_waf_client import AwsWafClient

OTHER = "198.51.100.9/32"  # written by someone else
IP = "192.0.2.1/32"


def aws_error(code):
    return ClientError({"Error": {"Code": code, "Message": "why"}}, "Operation")


class FakeWaf:
    """Two listing pages, and a LockToken that every write must match."""

    def __init__(self, addresses=()):
        self.addresses = list(addresses)
        self.token = 0
        self.conflicts = 0  # writes that lose a race
        self.throttles = 0
        self.deleted = []

    def _bump(self):
        self.addresses.append(OTHER)
        self.token += 1

    def _write(self, token):
        if self.conflicts:
            self.conflicts -= 1
            self._bump()
        if token != str(self.token):
            raise aws_error("WAFOptimisticLockException")

    def list_ip_sets(self, Scope, NextMarker=None):
        if NextMarker is None:
            return {"IPSets": [{"Name": "other", "Id": "0", "LockToken": "x"}],
                    "NextMarker": "page2"}
        return {"IPSets": [{"Name": "soc-ipv4", "Id": "1",
                            "LockToken": str(self.token)}]}

    def get_ip_set(self, **kwargs):
        return {"IPSet": {"Id": "1", "Addresses": list(self.addresses)},
                "LockToken": str(self.token)}

    def update_ip_set(self, **kwargs):
        if self.throttles:
            self.throttles -= 1
            raise aws_error("ThrottlingException")
        self._write(kwargs["LockToken"])
        self.addresses = kwargs["Addresses"]
        self.token += 1
        return {"NextLockToken": str(self.token)}

    def delete_ip_set(self, **kwargs):
        self._write(kwargs["LockToken"])
        self.deleted.append(kwargs["Id"])


@pytest.fixture(autouse=True)
def sleeps(monkeypatch):
    delays = []
    monkeypatch.setattr("time.sleep", delays.append)
    return delays


def make(addresses=()):
    client = AwsWafClient("id", "secret-placeholder", "us-east-1", "soc")
    client.wafv2 = FakeWaf(addresses)
    return client, client.wafv2


def test_e30_set_on_a_later_page_is_found():
    client, fake = make()
    assert client.add_rules_bulk([IP])["success"] == [IP]
    assert fake.addresses == [IP]
    assert client.object_exists()


def test_e30_add_after_conflict_keeps_the_other_change():
    client, fake = make()
    fake.conflicts = 1
    assert client.add_rules_bulk([IP])["success"] == [IP]
    assert sorted(fake.addresses) == [IP, OTHER]


def test_e30_remove_and_cleanup_after_conflict():
    client, fake = make([IP])
    fake.conflicts = 1
    assert client.remove_rules_bulk([IP])["success"] == [IP]
    assert fake.addresses == [OTHER]
    fake.conflicts = 1
    assert client.cleanup() is True
    assert fake.addresses == []


def test_e30_delete_object_after_conflict():
    client, fake = make()
    fake.conflicts = 1
    client.remove_object()
    assert fake.deleted == ["1"]


def test_e30_lasting_conflict_fails_the_ips(sleeps):
    client, fake = make()
    fake.conflicts = 10
    result = client.add_rules_bulk([IP])
    assert [f["ip"] for f in result["failed"]] == [IP]
    assert result["success"] == []
    assert sleeps == [1, 2, 4]


def test_e30_throttling_backs_off_and_retries(sleeps):
    client, fake = make()
    fake.throttles = 2
    assert client.add_rules_bulk([IP])["success"] == [IP]
    assert sleeps == [1, 2]

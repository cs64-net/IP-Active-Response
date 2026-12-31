"""Property 44: Preview warnings.

**Validates: Requirements 23.4, 23.5, 23.6**

The limits below are written from the Requirement 23 table, independently of
``services.device_limits``. Totals are drawn around the limits so that both
sides of each comparison are reached.
"""

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from database import get_db
from engine_fakes import add_device
from engine_model import temp_db
from routes.preview import preview_result

LIMITS = {
    "aws_waf": 10000, "azure_nsg": 1000, "gcp_firewall": 500, "cisco_ios": 1000,
    "cisco_asa": 1000, "juniper_srx": 7500, "checkpoint": 10000,
    "juniper_mx": 85325,
}
PFSENSE_ALIAS_LIMIT = 5000
OTHER_TYPES = ("linux", "fortinet", "palo_alto", "unifi", "oci_nsg")


def limit_of(kind, method):
    if kind == "pfsense":
        return PFSENSE_ALIAS_LIMIT if method == "floating_rule" else None
    return LIMITS.get(kind)


devices = st.lists(
    st.tuples(
        st.sampled_from(("pfsense", "pfsense", *LIMITS, *OTHER_TYPES)),
        st.sampled_from(("floating_rule", "null_route")),
        st.booleans()),  # has a friendly name
    max_size=6)
thresholds = st.one_of(st.sampled_from((1, 500, 1_000_000)), st.integers(1, 100_000))


# Feature: engine-scale-review, Property 44: Preview warnings
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(fleet=devices, threshold=thresholds,
       listed=st.integers(0, 40), data=st.data())
def test_prop_44_preview_warnings(app, fleet, threshold, listed, data):
    """**Validates: Requirements 23.4, 23.5, 23.6**"""
    replaced = data.draw(st.integers(0, listed), label="replaced")
    edges = [threshold, 0] + [
        limit - listed + replaced
        for kind, method, _ in fleet if (limit := limit_of(kind, method))]
    count = data.draw(st.one_of(
        st.tuples(st.sampled_from(edges), st.integers(-1, 1)).map(
            lambda p: max(0, p[0] + p[1])),
        st.integers(0, 100_000)), label="count")

    with temp_db() as (db, _):
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET feed_warning_threshold = ?", (threshold,))
            conn.executemany(
                "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'x')",
                [(f"10.0.0.{n}/32",) for n in range(listed)])
        configured = []
        for n, (kind, method, named) in enumerate(fleet):
            name = f"name{n}" if named else ""
            device_id = add_device(db, kind, block_method=method,
                                   hostname=f"d{n}.invalid", friendly_name=name)
            configured.append((device_id, name or f"d{n}.invalid", kind,
                               limit_of(kind, method)))
        with app.test_request_context():
            body = preview_result(count, replaced).get_json()

    assert body["count"] == count
    assert body["warn"] is (count > threshold)
    # Each configured type with a limit is named once, with the limit
    assert sorted((e["device_type"], e["limit"]) for e in body["limits"]) == sorted(
        {(kind, limit) for _, _, kind, limit in configured if limit})
    total = listed - replaced + count
    assert [(e["id"], e["name"], e["device_type"], e["limit"])
            for e in body["devices_over"]] == [
        d for d in configured if d[3] and total > d[3]]

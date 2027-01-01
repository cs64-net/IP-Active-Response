"""Property 8: group mapping (Requirements 5.2, 5.3, 5.4, 5.5, 5.7, 14.4, 14.5).

Each example stores Group_Mappings and a default access, then signs one subject
in twice with different group claims. The second response alone must decide.
"""
import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from oidc_fake import Provider
from routes import sso_routes
from test_sso_signin import begin, connect, sso_accounts, wipe


@pytest.fixture(scope="module")
def provider():
    server = Provider()
    yield server
    server.close()


# Values that a loose comparison would confuse with one another
GROUPS = ["net-admins", "NET-ADMINS", "net-admin", "SOC Analysts", "SOC  Analysts",
          "a,b", "a", "b", "%", "\u00e9", "e\u0301", "0", "00000000-0000-0000-0000-000000000000"]
claimed = st.sampled_from(GROUPS + [" net-admins", "net-admins ", "", "other"])
claims = st.one_of(
    st.none(),  # no group claim at all
    claimed,  # a single string
    st.lists(claimed, max_size=5),
    st.lists(st.one_of(claimed, st.integers(), st.none(),
                       claimed.map(lambda g: [g]), claimed.map(lambda g: {g: 1})), max_size=4),
    st.sampled_from([0, True, {"net-admins": "admin"}]),
)
# Requirement 14.5: highest first, stated here so that a wrong order is caught
ORDER = ["admin", "honeypot_admin", "privileged_soc_operator", "soc_operator"]
FIELDS = dict(zip(ORDER, ["admin_groups", "honeypot_admin_groups", "privileged_groups",
                          "operator_groups"]))
mappings = st.dictionaries(st.sampled_from(GROUPS), st.sampled_from(ORDER), max_size=5)
defaults = st.sampled_from(["none"] + ORDER)


def expected_role(mapped: dict, default: str, value):
    """Requirements 5.2 to 5.5."""
    if not mapped:
        return None if default == "none" else default
    values = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    roles = [mapped[g] for g in values if isinstance(g, str) and g in mapped]
    return min(roles, key=ORDER.index) if roles else None


@settings(max_examples=100, deadline=None)
@given(mappings, defaults, claims, claims)
@example({"net-admins": "admin", "a": "soc_operator"}, "none", ["a", "net-admins"], ["a"])
@example({"net-admins": "admin"}, "admin", ["net-admins"], ["NET-ADMINS"])
@example({"a": "soc_operator"}, "admin", "a", None)
@example({}, "soc_operator", ["net-admins"], None)
@example({}, "none", ["net-admins"], [])
@example({"a": "soc_operator", "b": "privileged_soc_operator", "%": "honeypot_admin"}, "none",
         ["a", "b", "%"], ["a", "b"])
@example({"a": "honeypot_admin", "b": "admin"}, "none", ["a", "b"], ["a"])
@example({}, "privileged_soc_operator", None, ["a"])
def test_property_8_group_mapping(app, provider, mapped, default, first, second):
    """**Validates: Requirements 5.2, 5.3, 5.4, 5.5, 5.7, 14.4, 14.5**"""
    wipe()
    provider.claims.clear()
    provider.forge = None
    connection_id = connect(
        provider, default_access=default,
        **{field: "\n".join(g for g, r in mapped.items() if r == role)
           for role, field in FIELDS.items()})
    try:
        for value in (first, second):
            sso_routes._flow_limiter._attempts.clear()
            provider.claims["groups"] = value
            client = app.test_client()
            response = client.get(begin(client, provider, connection_id))
            role = expected_role(mapped, default, value)
            assert response.location == ("/dashboard" if role else "/login"), value
            assert [a["role"] for a in sso_accounts()] == ([role] if role else []), value
    finally:
        wipe()

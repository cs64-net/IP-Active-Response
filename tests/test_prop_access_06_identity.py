"""Property 6: SSO identity (Requirements 4.5, 4.6).

Each example signs several identities in through two connections of one
provider, with subjects, names and e-mail addresses that look alike or match the
Local_Account.
"""
import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from oidc_fake import Provider
from routes import sso_routes
from test_sso_signin import connect, local_accounts, sso_accounts, sso_login, wipe


@pytest.fixture(scope="module")
def provider():
    server = Provider()
    yield server
    server.close()


# Case, spacing, Unicode form, number-like and NUL variants must stay distinct
LOOKALIKES = ["a", "A", "a ", " a", "a\x00", "a\x00b", "\u00e9", "e\u0301", "1", "01",
              "1.0", "analyst", "%", "_", "x" * 255]
subjects = st.sampled_from(LOOKALIKES) | st.text(
    st.characters(exclude_categories=["Cs"]), min_size=1, max_size=255)
identities = st.tuples(
    st.integers(0, 1), subjects,
    st.sampled_from(["analyst", "Analyst", "Sam", ""]),
    st.sampled_from(["analyst", "analyst@example.invalid", ""]),
)


@settings(max_examples=100, deadline=None)
@given(st.lists(identities, min_size=2, max_size=4))
@example([(0, "a", "analyst", "analyst"), (1, "a", "analyst", "analyst"),
          (0, "a", "Sam", "")])
@example([(0, "a", "", ""), (0, "A", "", ""), (0, "a ", "", ""), (0, "a\x00", "", "")])
def test_property_6_sso_identity(app, provider, sign_ins):
    """**Validates: Requirements 4.5, 4.6**"""
    wipe()
    provider.claims.clear()
    provider.forge = None
    ids = [connect(provider, name="One"), connect(provider, name="Two")]
    local = local_accounts()
    reached = []
    try:
        for connection, subject, name, email in sign_ins:
            sso_routes._flow_limiter._attempts.clear()
            provider.claims.update(name=name, email=email)
            session = sso_login(app.test_client(), provider, ids[connection], subject)
            assert session["auth"] == "sso"
            reached.append(((connection, subject), session["uid"]))
        for key, uid in reached:
            for other_key, other_uid in reached:
                assert (uid == other_uid) is (key == other_key), (key, other_key)
        assert len(sso_accounts()) == len({key for key, _ in reached})
        assert local_accounts() == local
    finally:
        wipe()

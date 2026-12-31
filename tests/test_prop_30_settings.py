"""Property 30: Settings are bounded.

**Validates: Requirements 17.2, 17.3**
"""
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from conftest import login
from database import get_db
from services.settings import SETTINGS, read_setting


@pytest.fixture
def web(client):
    """A logged-in client; the settings row is restored afterwards."""
    before = stored()
    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    yield client
    save(before)


def stored():
    with get_db() as conn:
        row = conn.execute("SELECT * FROM app_settings WHERE id = 1").fetchone()
    return {name: row[name] for name in SETTINGS}


def save(values):
    with get_db() as conn:
        conn.execute(
            f"UPDATE app_settings SET {', '.join(f'{n} = ?' for n in values)} WHERE id = 1",
            list(values.values()))


def valid(name):
    s = SETTINGS[name]
    return st.sampled_from((s.minimum, s.maximum)) | st.integers(s.minimum, s.maximum)


def out_of_range(name):
    s = SETTINGS[name]
    return (st.sampled_from((s.minimum - 1, s.maximum + 1))
            | st.integers(-10**12, s.minimum - 1) | st.integers(s.maximum + 1, 10**12))


@st.composite
def submissions(draw):
    """``(as_json, data, bad)``: some settings, of which *bad* are not acceptable."""
    as_json = draw(st.booleans())
    names = draw(st.lists(st.sampled_from(sorted(SETTINGS)), min_size=1, max_size=4,
                          unique=True))
    bad = set(draw(st.lists(st.sampled_from(names), max_size=2, unique=True)))
    data = {}
    for name in names:
        if name not in bad:
            data[name] = draw(valid(name))
        elif as_json:  # JSON must carry an integer
            data[name] = draw(out_of_range(name) | st.sampled_from(
                (None, True, 1.5, str(SETTINGS[name].minimum), "", [])))
        else:
            data[name] = draw(out_of_range(name) | st.sampled_from(("abc", "1.5", "1e3", "0x10")))
    return as_json, data, bad


# Feature: engine-scale-review, Property 30: Settings are bounded
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(submission=submissions())
def test_property_30_a_bad_value_rejects_the_whole_submission(web, submission):
    as_json, data, bad = submission
    before = stored()
    if as_json:
        response = web.post("/settings/engine-config", json=data)
        assert response.status_code == (400 if bad else 200)
        if bad:
            errors = " ".join(response.get_json()["errors"])
    else:
        response = web.post("/settings/update", data=data, follow_redirects=True)
        errors = response.get_data(as_text=True)
    for name in bad:
        s = SETTINGS[name]
        assert f"{name} must be a whole number from {s.minimum} to {s.maximum}" in errors
    assert stored() == (before if bad else {**before, **data})


# Feature: engine-scale-review, Property 30: Settings are bounded
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(values=st.fixed_dictionaries(
    {name: valid(name) | out_of_range(name) for name in SETTINGS}))
def test_property_30_stored_values_read_as_the_nearest_limit(web, values):
    save(values)
    expected = {name: min(max(value, SETTINGS[name].minimum), SETTINGS[name].maximum)
                for name, value in values.items()}
    with get_db() as conn:
        assert {name: read_setting(conn, name) for name in SETTINGS} == expected
    shown = web.get("/settings/engine-config").get_json()["config"]
    assert {name: shown[name] for name in SETTINGS} == expected

"""Tests for services/settings.py and services/clock.py."""

from datetime import datetime, timedelta, timezone

import pytest

from clock_fake import FakeClock
from config import Config
from database import get_db
from engine_fakes import make_db
from services import clock
from services.settings import SETTINGS, read_setting, validate_settings

# Requirement 17 table: name -> (default, minimum, maximum)
REQUIRED = {
    "monitor_interval": (300, 30, 86400),
    "offline_max_check_interval": (3600, 60, 86400),
    "check_timeout": (10, 1, 60),
    "offline_failure_threshold": (1, 1, 10),
    "full_resync_after_offline_hours": (24, 0, 720),
    "full_resync_interval_hours": (24, 0, 720),
    "status_summary_threshold": (20, 1, 500),
    "max_retry_attempts": (3, 1, 20),
    "retry_backoff_base": (30, 5, 3600),
    "reconciliation_interval": (900, 60, 86400),
    "audit_retention_days": (90, 1, 3650),
    "concurrency_limit": (10, 1, 50),
    "feed_warning_threshold": (500, 1, 1_000_000),  # Requirement 25.3
}


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def stored(db_path, name, value):
    with get_db(db_path) as conn:
        conn.execute(f"UPDATE app_settings SET {name} = ? WHERE id = 1", (value,))
        return read_setting(conn, name)


def test_ranges_and_defaults_match_requirement_17():
    assert {name: s[:3] for name, s in SETTINGS.items()} == REQUIRED


def test_new_database_reads_the_stored_values(db_path):
    # init_db seeds monitor_interval from Config; the other columns use their defaults
    with get_db(db_path) as conn:
        assert {n: read_setting(conn, n) for n in SETTINGS} == {
            **{n: s.default for n, s in SETTINGS.items()},
            "monitor_interval": Config.MONITOR_INTERVAL,
        }


@pytest.mark.parametrize("name", REQUIRED)
def test_stored_values_outside_the_range_are_clamped(db_path, name):
    _, low, high = REQUIRED[name]
    assert stored(db_path, name, low - 1) == low
    assert stored(db_path, name, high + 1) == high
    assert stored(db_path, name, low) == low
    assert stored(db_path, name, high) == high


@pytest.mark.parametrize("value", [None, "abc", float("inf")])
def test_unusable_stored_value_reads_as_the_default(db_path, value):
    assert stored(db_path, "retry_backoff_base", value) == 30


def test_missing_settings_row_reads_as_the_default(db_path):
    with get_db(db_path) as conn:
        conn.execute("DELETE FROM app_settings")
        assert read_setting(conn, "concurrency_limit") == 10


def test_unknown_setting_name_is_rejected(db_path):
    with get_db(db_path) as conn, pytest.raises(KeyError):
        read_setting(conn, "protected_ranges")


@pytest.mark.parametrize("name", REQUIRED)
def test_validation_accepts_the_limits_and_rejects_beyond_them(name):
    _, low, high = REQUIRED[name]
    for value in (low, high):
        assert validate_settings({name: value}) == ({name: value}, [])
    for value in (low - 1, high + 1):
        values, errors = validate_settings({name: value})
        assert values == {}
        assert errors == [f"{name} must be a whole number from {low} to {high}"]


@pytest.mark.parametrize("value", [True, 5.0, 5.5, "5", "", None, [5]])
def test_json_values_must_be_integers(value):
    values, errors = validate_settings({"concurrency_limit": value})
    assert values == {} and len(errors) == 1


def test_form_values_are_parsed_and_blank_fields_skipped():
    form = {"monitor_interval": " 60 ", "concurrency_limit": "", "csrf_token": "x"}
    assert validate_settings(form, from_form=True) == ({"monitor_interval": 60}, [])


@pytest.mark.parametrize("text", ["abc", "5.0", "1e2", "1_0", "9" * 5000])
def test_form_text_that_is_not_a_whole_number_is_rejected(text):
    values, errors = validate_settings({"concurrency_limit": text}, from_form=True)
    assert values == {} and len(errors) == 1


def test_one_invalid_setting_rejects_the_whole_submission():
    values, errors = validate_settings(
        {"monitor_interval": 60, "max_retry_attempts": 0, "retry_backoff_base": 1}
    )
    assert values == {}
    assert [e.split()[0] for e in errors] == ["max_retry_attempts", "retry_backoff_base"]


def test_clock_returns_current_utc_time():
    before = datetime.now(timezone.utc)
    value = clock.now()
    assert value.utcoffset() == timedelta(0)
    assert before <= value <= datetime.now(timezone.utc)


def test_fake_clock_replaces_now_and_advances_by_hand(monkeypatch):
    fake = FakeClock().install(monkeypatch)
    start = clock.now()
    assert clock.now() == start
    fake.advance(3600)
    assert clock.now() - start == timedelta(hours=1)

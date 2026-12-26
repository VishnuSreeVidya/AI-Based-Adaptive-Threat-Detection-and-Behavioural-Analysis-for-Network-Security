"""Focused tests for backend.app.core.config validators.

These tests construct Settings directly (no .env, no env leakage) so they are
fast, deterministic, and do not import any ML service.
"""

from __future__ import annotations

import pytest

from backend.app.core.config import Settings


# Keys that could leak from the developer environment / .env and skew defaults.
_CONFIG_KEYS = (
    "APP_NAME",
    "APP_ENV",
    "DEBUG",
    "SECRET_KEY",
    "ALLOWED_HOSTS",
    "DATABASE_URL",
    "LOG_LEVEL",
    "MONITORING_WINDOW_INTERVAL",
)


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch):
    for key in _CONFIG_KEYS:
        monkeypatch.delenv(key, raising=False)


def _settings(**kwargs):
    # _env_file=None prevents reading the repository .env file.
    return Settings(_env_file=None, **kwargs)


# ---------------------------------------------------------------------------
# LOG_LEVEL
# ---------------------------------------------------------------------------


def test_log_level_default_is_info():
    assert _settings().LOG_LEVEL == "INFO"


@pytest.mark.parametrize("value,expected", [
    ("debug", "DEBUG"),
    ("Info", "INFO"),
    ("WARNING", "WARNING"),
    (" error ", "ERROR"),
    ("CRITICAL", "CRITICAL"),
    ("notset", "NOTSET"),
])
def test_log_level_accepts_valid_case_insensitive(value, expected):
    assert _settings(LOG_LEVEL=value).LOG_LEVEL == expected


@pytest.mark.parametrize("value", ["", "   ", "verbose", "TRACE", "10", None, 123])
def test_log_level_invalid_or_blank_falls_back_to_info(value):
    assert _settings(LOG_LEVEL=value).LOG_LEVEL == "INFO"


# ---------------------------------------------------------------------------
# MONITORING_WINDOW_INTERVAL
# ---------------------------------------------------------------------------


def test_monitoring_window_interval_default_is_3():
    s = _settings()
    assert s.MONITORING_WINDOW_INTERVAL == 3.0


@pytest.mark.parametrize("value,expected", [
    (5, 5.0),
    (2.5, 2.5),
    ("4.0", 4.0),
    (" 1.25 ", 1.25),
    (0.1, 0.1),
])
def test_monitoring_window_interval_accepts_positive_values(value, expected):
    assert _settings(MONITORING_WINDOW_INTERVAL=value).MONITORING_WINDOW_INTERVAL == expected


@pytest.mark.parametrize("value", [
    0,
    0.0,
    -1,
    -0.5,
    "0",
    "-3",
    "abc",
    "",
    "   ",
    None,
    float("nan"),
    float("inf"),
    float("-inf"),
    "nan",
    "inf",
    "-inf",
])
def test_monitoring_window_interval_invalid_nonpositive_or_nonfinite_falls_back(value):
    assert _settings(MONITORING_WINDOW_INTERVAL=value).MONITORING_WINDOW_INTERVAL == 3.0


# ---------------------------------------------------------------------------
# DEBUG
# ---------------------------------------------------------------------------


def test_debug_default_is_true():
    assert _settings().DEBUG is True


@pytest.mark.parametrize("value", [True, "true", "True", "1", "yes", "Y", "on", " t ", 1])
def test_debug_true_values(value):
    assert _settings(DEBUG=value).DEBUG is True


@pytest.mark.parametrize("value", [False, "false", "False", "0", "no", "N", "off", " f "])
def test_debug_false_values(value):
    assert _settings(DEBUG=value).DEBUG is False


@pytest.mark.parametrize("value", ["", "   ", "maybe", "2", None])
def test_debug_unrecognised_falls_back_to_default_true(value):
    # Unrecognised values fall back to the declared default (True).
    assert _settings(DEBUG=value).DEBUG is True

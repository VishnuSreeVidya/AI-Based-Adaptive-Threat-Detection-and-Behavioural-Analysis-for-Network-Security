"""Focused tests for backend/app/main.py logging helpers.

These tests load the target functions from source (AST extraction) so they do
not import backend.app.main (which would pull route/ML modules and run
module-level side effects). They only exercise stdlib logging behavior.
"""

from __future__ import annotations

import ast
import logging
from pathlib import Path


MAIN_PATH = Path(__file__).resolve().parents[1] / "backend" / "app" / "main.py"


def _load_main_funcs(*, log_level="INFO"):
    source = MAIN_PATH.read_text(encoding="utf-8-sig")
    tree = ast.parse(source)
    wanted = {"_resolve_log_level", "_configure_logging"}
    parts = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            parts.append(ast.get_source_segment(source, node))
    ns = {
        "logging": logging,
        "settings": type("SettingsStub", (), {"LOG_LEVEL": log_level})(),
        "logger": logging.getLogger("test.main.logging"),
    }
    exec("\n\n".join(parts), ns)
    return ns


# ---------------------------------------------------------------------------
# _resolve_log_level
# ---------------------------------------------------------------------------


def test_resolve_log_level_known_values_case_insensitive():
    ns = _load_main_funcs()
    f = ns["_resolve_log_level"]
    assert f("INFO") == logging.INFO
    assert f("debug") == logging.DEBUG
    assert f(" warning ") == logging.WARNING
    assert f("ERROR") == logging.ERROR
    assert f("CRITICAL") == logging.CRITICAL
    assert f("NOTSET") == logging.NOTSET


def test_resolve_log_level_unknown_or_missing_defaults_to_info():
    ns = _load_main_funcs()
    f = ns["_resolve_log_level"]
    assert f("VERBOSE") == logging.INFO
    assert f("") == logging.INFO
    assert f("   ") == logging.INFO
    assert f(None) == logging.INFO
    assert f(123) == logging.INFO


# ---------------------------------------------------------------------------
# _configure_logging
# ---------------------------------------------------------------------------


def test_configure_logging_no_handlers_uses_basicconfig(monkeypatch):
    ns = _load_main_funcs(log_level="DEBUG")
    calls = {}

    def fake_basicConfig(**kwargs):
        calls.update(kwargs)

    monkeypatch.setattr(logging, "basicConfig", fake_basicConfig)
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    # ensure setLevel is observable
    root_levels = []
    monkeypatch.setattr(root, "setLevel", lambda lvl: root_levels.append(lvl))

    module_logger = ns["logger"]
    module_levels = []
    monkeypatch.setattr(module_logger, "setLevel", lambda lvl: module_levels.append(lvl))

    ns["_configure_logging"]()

    assert calls["level"] == logging.DEBUG
    assert "format" in calls
    # root.setLevel not called in the no-handlers branch (basicConfig handles it)
    assert root_levels == []
    assert module_levels == [logging.DEBUG]


def test_configure_logging_existing_handlers_preserves_handlers_and_sets_root_level(monkeypatch):
    ns = _load_main_funcs(log_level="WARNING")
    calls = []

    def fake_basicConfig(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(logging, "basicConfig", fake_basicConfig)
    root = logging.getLogger()
    sentinel_handler = logging.NullHandler()
    monkeypatch.setattr(root, "handlers", [sentinel_handler])
    root_levels = []
    monkeypatch.setattr(root, "setLevel", lambda lvl: root_levels.append(lvl))

    module_logger = ns["logger"]
    module_levels = []
    monkeypatch.setattr(module_logger, "setLevel", lambda lvl: module_levels.append(lvl))

    ns["_configure_logging"]()

    # No duplicate handler / no basicConfig call when handlers already exist.
    assert calls == []
    assert root.handlers == [sentinel_handler]
    # Configured level is still respected.
    assert root_levels == [logging.WARNING]
    assert module_levels == [logging.WARNING]


def test_configure_logging_invalid_level_falls_back_to_info(monkeypatch):
    ns = _load_main_funcs(log_level="BOGUS")
    calls = {}

    def fake_basicConfig(**kwargs):
        calls.update(kwargs)

    monkeypatch.setattr(logging, "basicConfig", fake_basicConfig)
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "setLevel", lambda lvl: None)
    module_logger = ns["logger"]
    module_levels = []
    monkeypatch.setattr(module_logger, "setLevel", lambda lvl: module_levels.append(lvl))

    ns["_configure_logging"]()

    assert calls["level"] == logging.INFO
    assert module_levels == [logging.INFO]

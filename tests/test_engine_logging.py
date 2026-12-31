"""The application log: library noise stays out and the file rotates."""
import logging

import pytest

import app as app_module


@pytest.fixture
def fresh_logging(monkeypatch):
    """Let ``_configure_logging`` set up a root logger that has no handlers yet."""
    root = logging.getLogger()
    libraries = [logging.getLogger(name) for name in ("apscheduler", "paramiko")]
    levels = [logger.level for logger in (root, *libraries)]
    monkeypatch.setattr(root, "handlers", [])
    yield root
    for handler in root.handlers:
        handler.close()
    for logger, level in zip((root, *libraries), levels):
        logger.setLevel(level)


def test_log_drops_library_info_keeps_warnings_and_rotates(tmp_path, monkeypatch, fresh_logging):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "app.db"))
    monkeypatch.setattr(app_module, "LOG_MAX_BYTES", 2000)
    log = tmp_path / "soc_ip_blocker.log"
    log.write_text("old line\n" * 500)
    # pytest adds its own capture handlers during the call
    fresh_logging.handlers.clear()

    app_module._configure_logging()
    executor = logging.getLogger("apscheduler.executors.default")
    executor.info("routine job run")
    executor.error("job raised")
    logging.getLogger("paramiko.transport").info("routine connect")
    logging.getLogger("services.push_orchestrator").info("operation done")

    written = log.read_text()
    assert "routine" not in written
    assert "job raised" in written and "operation done" in written
    # The oversized file was kept, not truncated
    assert (tmp_path / "soc_ip_blocker.log.1").read_text() == "old line\n" * 500

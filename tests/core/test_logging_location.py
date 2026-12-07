"""Log files belong in the log directory, never beside the source."""

import logging

from src.core.config import LoggingConfig
from src.core.logging import configure_logging


def test_console_logs_go_under_the_log_dir(tmp_path):
    root, console = logging.getLogger(), logging.getLogger("sami.ai_controller")
    handlers = (root.handlers[:], console.handlers[:])
    level = root.level
    flags = (getattr(root, "_sami_logging_configured", False),
             getattr(console, "_sami_ai_controller_logging_configured", False))
    root._sami_logging_configured = False
    console._sami_ai_controller_logging_configured = False
    console.handlers = []
    try:
        configure_logging(LoggingConfig(log_dir=str(tmp_path)))
        assert (tmp_path / "ai_controller" / "error.log").is_file()
    finally:
        for handler in set(root.handlers + console.handlers) - set(handlers[0] + handlers[1]):
            handler.close()
        root.handlers, console.handlers = handlers
        root.setLevel(level)
        root._sami_logging_configured, console._sami_ai_controller_logging_configured = flags


def test_debug_reload_starts_on_a_fresh_checkout(tmp_path):
    """uvicorn crashes on an absolute exclude that is not a folder, so none may name one that is not shipped."""
    from uvicorn.config import resolve_reload_patterns

    from src.ai_controller.web.server import uvicorn_reload_kwargs

    web = tmp_path / "src" / "ai_controller" / "web"
    (web / "static").mkdir(parents=True)
    (web / "templates").mkdir()
    resolve_reload_patterns(uvicorn_reload_kwargs(tmp_path)["reload_excludes"], [])

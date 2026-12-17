"""Logging setup.

Two streams are produced:

* the application log, one JSON object per line, for machine reading and for
  the diagnostics module;
* the audit log, one JSON object per administrative action, which is also
  written to the database by :mod:`deizzen.audit`.

Every message is redacted of passwords before it leaves the process; the
application never formats a credential into a log record in the first place, and
:func:`redact` is the second line of defence.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

APPLICATION_LOGGER = "deizzen"
AUDIT_LOGGER = "deizzen.audit"

_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|private[_-]?key)\b(\s*[:=]\s*)(\S+)"
)


def redact(message: str) -> str:
    """Remove anything that looks like an inline credential."""
    return _SECRET_PATTERN.sub(r"\1\2<redacted>", message)


class JsonFormatter(logging.Formatter):
    """One JSON object per line, UTC timestamps, no secret values."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = redact(self.formatException(record.exc_info))
        for key, value in getattr(record, "context", {}).items():
            payload[key] = value
        return json.dumps(payload, ensure_ascii=False)


class HumanFormatter(logging.Formatter):
    """Compact single line format for interactive use."""

    def format(self, record: logging.LogRecord) -> str:
        stamp = datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%H:%M:%S")
        return f"{stamp} {record.levelname.lower():7} {redact(record.getMessage())}"


def configure_logging(
    application_log: Path | None = None,
    audit_log: Path | None = None,
    verbose: bool = False,
) -> None:
    """Install handlers. Missing directories are ignored, not fatal."""
    root = logging.getLogger(APPLICATION_LOGGER)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    root.handlers.clear()
    root.propagate = False

    console = logging.StreamHandler(stream=sys.stderr)
    console.setLevel(logging.DEBUG if verbose else logging.WARNING)
    console.setFormatter(HumanFormatter())
    root.addHandler(console)

    if application_log is not None:
        handler = _file_handler(application_log)
        if handler is not None:
            handler.setFormatter(JsonFormatter())
            handler.setLevel(logging.DEBUG if verbose else logging.INFO)
            root.addHandler(handler)

    audit = logging.getLogger(AUDIT_LOGGER)
    audit.setLevel(logging.INFO)
    audit.handlers.clear()
    audit.propagate = False
    if audit_log is not None:
        handler = _file_handler(audit_log)
        if handler is not None:
            handler.setFormatter(JsonFormatter())
            audit.addHandler(handler)


def _file_handler(path: Path) -> logging.Handler | None:
    """Open a log file, or return None when the installation has no log directory.

    A missing or unwritable directory is normal for a development checkout, so it
    is reported at debug level. A file that exists but cannot be opened is a real
    problem on an installed system and is reported as a warning.
    """
    logger = logging.getLogger(APPLICATION_LOGGER)
    existed = path.exists()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.handlers.WatchedFileHandler(path, encoding="utf-8")
    except OSError as exc:
        if existed:
            logger.warning("cannot open log file %s: %s", path, exc)
        else:
            logger.debug("file logging disabled, %s is not writable: %s", path.parent, exc)
        return None
    return handler


def get_logger(name: str = "") -> logging.Logger:
    return logging.getLogger(f"{APPLICATION_LOGGER}.{name}" if name else APPLICATION_LOGGER)


def get_audit_logger() -> logging.Logger:
    return logging.getLogger(AUDIT_LOGGER)

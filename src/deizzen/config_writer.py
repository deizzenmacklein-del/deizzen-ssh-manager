"""Writing configuration changes back to ``deizzen.yaml``.

Only settings DEIZZEN owns are written. The file is replaced atomically with
owner-only permissions, and any key that is not a known setting is left alone
rather than being dropped.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

import yaml

from .config import Config
from .errors import ConfigError


def write_setting(config: Config, key: str, value: Any, path: Path | None = None) -> None:
    """Set one configuration key, preserving every other key in the file."""
    target = path or config.paths.config_file
    existing: dict[str, Any] = {}
    if target.is_file():
        try:
            loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"cannot read {target}: {exc}") from exc
        if loaded is not None and not isinstance(loaded, dict):
            raise ConfigError(f"{target} must contain a mapping of settings")
        existing = dict(loaded or {})
    existing[key] = value
    _atomic_write(target, yaml.safe_dump(existing, sort_keys=True, default_flow_style=False))


def write_settings(config: Config, values: dict[str, Any], path: Path | None = None) -> None:
    """Write several settings as one rollback-safe operation.

    A half-written certificate change would leave Nginx and Xray pointing at
    different files, so the original bytes are restored if any key fails.
    """
    target = path or config.paths.config_file
    previous = target.read_bytes() if target.is_file() else None
    if previous is not None:
        backup = target.with_name(target.name + ".deizzen-backup")
        backup.unlink(missing_ok=True)
        backup.write_bytes(previous)
        os.chmod(backup, 0o600)
    try:
        for key, value in values.items():
            write_setting(config, key, value, path=target)
    except Exception:
        if previous is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(previous)
            os.chmod(target, 0o600)
        raise


def _atomic_write(target: Path, content: str) -> None:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            dir=str(target.parent), prefix=".deizzen-", suffix=".tmp"
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(content)
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
        except Exception:
            Path(temporary).unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise ConfigError(f"cannot write {target}: {exc}") from exc

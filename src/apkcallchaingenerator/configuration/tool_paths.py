"""Load and validate the Apktool JAR path from YAML."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


class ToolConfigError(ValueError):
    """Raised when the Apktool configuration is missing or invalid."""


@dataclass(frozen=True)
class ToolPaths:
    apktool_jar: Path


def _default_config_path() -> Path:
    return Path(__file__).resolve().parents[3] / "config" / "tool_paths.yaml"


def load_tool_paths(path: str | Path | None = None) -> ToolPaths:
    """Load the configured Apktool JAR path."""
    config_path = Path(path) if path is not None else _default_config_path()
    if not config_path.is_file():
        raise ToolConfigError(f"Tool configuration not found: {config_path}")

    try:
        with config_path.open("r", encoding="utf-8") as config_file:
            raw_config: Any = yaml.safe_load(config_file)
    except (OSError, yaml.YAMLError) as exc:
        raise ToolConfigError(f"Could not read tool configuration: {exc}") from exc

    if not isinstance(raw_config, dict):
        raise ToolConfigError("Tool configuration must be a YAML mapping.")

    value = raw_config.get("apktool_jar")
    if not isinstance(value, str) or not value.strip():
        raise ToolConfigError("tool_paths.apktool_jar must be a non-empty path string.")

    apktool_jar = Path(value).expanduser()
    if apktool_jar.suffix.lower() != ".jar":
        raise ToolConfigError("tool_paths.apktool_jar must point to a .jar file.")
    return ToolPaths(apktool_jar=apktool_jar)


def validate_tool_paths(paths: ToolPaths) -> None:
    """Raise a clear error when the configured Apktool JAR does not exist."""
    if not paths.apktool_jar.is_file():
        raise ToolConfigError(f"Apktool JAR not found: {paths.apktool_jar}")

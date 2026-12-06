"""Load configured paths for external Android analysis tools."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


class ToolConfigError(ValueError):
    """Raised when the external tool configuration is missing or invalid."""


@dataclass(frozen=True)
class ToolPaths:
    apktool_jar: Path
    jadx_gui: Path


def _require_path(data: dict[str, Any], key: str) -> Path:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ToolConfigError(f"tool_paths.{key} must be a non-empty path string.")
    return Path(value).expanduser()


def load_tool_paths(path: str | Path | None = None) -> ToolPaths:
    """Load external tool paths from config/tool_paths.yaml."""
    config_path = (
        Path(path)
        if path is not None
        else Path(__file__).resolve().parents[2] / "config" / "tool_paths.yaml"
    )
    if not config_path.is_file():
        raise ToolConfigError(f"Tool configuration not found: {config_path}")

    try:
        with config_path.open("r", encoding="utf-8") as config_file:
            raw_config = yaml.safe_load(config_file)
    except (OSError, yaml.YAMLError) as exc:
        raise ToolConfigError(f"Could not read tool configuration: {exc}") from exc

    if not isinstance(raw_config, dict):
        raise ToolConfigError("Tool configuration must be a YAML mapping.")

    return ToolPaths(
        apktool_jar=_require_path(raw_config, "apktool_jar"),
        jadx_gui=_require_path(raw_config, "jadx_gui"),
    )


def validate_tool_paths(tool_paths: ToolPaths) -> None:
    """Raise a clear error when a configured tool file does not exist."""
    if not tool_paths.apktool_jar.is_file():
        raise ToolConfigError(
            f"Apktool JAR not found: {tool_paths.apktool_jar}"
        )
    if tool_paths.apktool_jar.suffix.lower() != ".jar":
        raise ToolConfigError(
            f"Apktool path must point to a .jar file: {tool_paths.apktool_jar}"
        )

    if not tool_paths.jadx_gui.is_file():
        raise ToolConfigError(
            f"JADX GUI launcher not found: {tool_paths.jadx_gui}"
        )
    if tool_paths.jadx_gui.suffix.lower() != ".bat":
        raise ToolConfigError(
            f"JADX GUI path must point to a .bat file: {tool_paths.jadx_gui}"
        )

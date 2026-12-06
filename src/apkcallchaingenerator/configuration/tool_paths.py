"""Load and validate external Android tool paths from YAML."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


class ToolConfigError(ValueError):
    """Raised when tool configuration is missing, malformed, or unusable."""


@dataclass(frozen=True)
class ToolPaths:
    apktool_jar: Path
    jadx_cli: Path


def _default_config_path() -> Path:
    return Path(__file__).resolve().parents[3] / "config" / "tool_paths.yaml"


def load_tool_paths(path: str | Path | None = None) -> ToolPaths:
    """Load configured executable paths without requiring the tools to exist yet."""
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

    parsed: dict[str, Path] = {}
    for key in ("apktool_jar", "jadx_cli"):
        value = raw_config.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ToolConfigError(f"tool_paths.{key} must be a non-empty path string.")
        parsed[key] = Path(value).expanduser()

    if parsed["apktool_jar"].suffix.lower() != ".jar":
        raise ToolConfigError("tool_paths.apktool_jar must point to a .jar file.")
    if parsed["jadx_cli"].suffix.lower() not in {".bat", ".cmd", ".sh"}:
        raise ToolConfigError(
            "tool_paths.jadx_cli must point to a command-line script "
            "(.bat, .cmd, or .sh), not the JADX GUI launcher."
        )

    return ToolPaths(**parsed)


def validate_tool_paths(paths: ToolPaths) -> None:
    """Raise a clear error when either configured tool path does not exist."""
    missing = [
        f"{name}: {path}"
        for name, path in (
            ("Apktool JAR", paths.apktool_jar),
            ("JADX CLI", paths.jadx_cli),
        )
        if not path.is_file()
    ]
    if missing:
        details = "\\n".join(missing)
        raise ToolConfigError(f"Configured Android tool file(s) not found:\\n{details}")

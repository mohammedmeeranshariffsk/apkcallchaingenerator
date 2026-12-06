"""Load and validate behaviour indicators from the YAML catalogue."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


class CatalogueError(ValueError):
    """Raised when the behaviour catalogue is missing or malformed."""


@dataclass(frozen=True)
class StringIndicator:
    value: str
    match: str
    confidence: str
    note: str | None = None


@dataclass(frozen=True)
class ApiIndicator:
    class_descriptor: str
    methods: tuple[str, ...]
    role: str


@dataclass(frozen=True)
class IndicatorGroup:
    permissions: tuple[str, ...] = ()
    strings: tuple[StringIndicator, ...] = ()
    apis: tuple[ApiIndicator, ...] = ()
    note: str | None = None


@dataclass(frozen=True)
class Behaviour:
    key: str
    title: str
    description: str
    sources: IndicatorGroup
    transformations: IndicatorGroup
    sinks: IndicatorGroup
    supporting_indicators: IndicatorGroup


@dataclass(frozen=True)
class Catalogue:
    version: int
    behaviours: dict[str, Behaviour]
    analysis: dict[str, Any]


_ALLOWED_MATCHES = {"exact", "contains", "prefix", "suffix", "regex"}
_ALLOWED_CONFIDENCE = {"low", "medium", "high"}


def _require_mapping(value: Any, location: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CatalogueError(f"{location} must be a YAML mapping.")
    return value


def _optional_text(value: Any, location: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise CatalogueError(f"{location} must be a non-empty string when provided.")
    return value


def _parse_group(value: Any, location: str) -> IndicatorGroup:
    data = _require_mapping(value if value is not None else {}, location)

    permissions = data.get("permissions", [])
    if not isinstance(permissions, list) or not all(
        isinstance(item, str) and item.strip() for item in permissions
    ):
        raise CatalogueError(f"{location}.permissions must be a list of non-empty strings.")

    raw_strings = data.get("strings", [])
    if not isinstance(raw_strings, list):
        raise CatalogueError(f"{location}.strings must be a list.")
    strings: list[StringIndicator] = []
    for index, raw in enumerate(raw_strings):
        item_location = f"{location}.strings[{index}]"
        item = _require_mapping(raw, item_location)
        indicator_value = item.get("value")
        match = item.get("match", "exact")
        confidence = item.get("confidence", "medium")
        if not isinstance(indicator_value, str) or not indicator_value:
            raise CatalogueError(f"{item_location}.value must be a non-empty string.")
        if match not in _ALLOWED_MATCHES:
            raise CatalogueError(f"{item_location}.match must be one of {sorted(_ALLOWED_MATCHES)}.")
        if confidence not in _ALLOWED_CONFIDENCE:
            raise CatalogueError(
                f"{item_location}.confidence must be one of {sorted(_ALLOWED_CONFIDENCE)}."
            )
        strings.append(
            StringIndicator(
                value=indicator_value,
                match=match,
                confidence=confidence,
                note=_optional_text(item.get("note"), f"{item_location}.note"),
            )
        )

    raw_apis = data.get("apis", [])
    if not isinstance(raw_apis, list):
        raise CatalogueError(f"{location}.apis must be a list.")
    apis: list[ApiIndicator] = []
    for index, raw in enumerate(raw_apis):
        item_location = f"{location}.apis[{index}]"
        item = _require_mapping(raw, item_location)
        class_descriptor = item.get("class")
        methods = item.get("methods")
        role = item.get("role")
        if not isinstance(class_descriptor, str) or not class_descriptor.strip():
            raise CatalogueError(f"{item_location}.class must be a non-empty string.")
        if not isinstance(methods, list) or not methods or not all(
            isinstance(method, str) and method.strip() for method in methods
        ):
            raise CatalogueError(f"{item_location}.methods must be a non-empty list of strings.")
        if not isinstance(role, str) or not role.strip():
            raise CatalogueError(f"{item_location}.role must be a non-empty string.")
        apis.append(ApiIndicator(class_descriptor, tuple(methods), role))

    return IndicatorGroup(
        permissions=tuple(permissions),
        strings=tuple(strings),
        apis=tuple(apis),
        note=_optional_text(data.get("note"), f"{location}.note"),
    )


def load_catalogue(path: str | Path | None = None) -> Catalogue:
    """Load the repository catalogue, or a catalogue at an explicit path."""
    catalogue_path = (
        Path(path)
        if path is not None
        else Path(__file__).resolve().parents[3] / "config" / "behaviour_catalogue.yaml"
    )
    if not catalogue_path.is_file():
        raise CatalogueError(f"Behaviour catalogue not found: {catalogue_path}")

    try:
        with catalogue_path.open("r", encoding="utf-8") as catalogue_file:
            raw_catalogue = yaml.safe_load(catalogue_file)
    except (OSError, yaml.YAMLError) as exc:
        raise CatalogueError(f"Could not read behaviour catalogue: {exc}") from exc

    root = _require_mapping(raw_catalogue, "catalogue")
    version = root.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise CatalogueError("catalogue.version must be a positive integer.")

    raw_behaviours = _require_mapping(root.get("behaviours"), "catalogue.behaviours")
    if not raw_behaviours:
        raise CatalogueError("catalogue.behaviours must contain at least one behaviour.")

    behaviours: dict[str, Behaviour] = {}
    for key, raw in raw_behaviours.items():
        location = f"catalogue.behaviours.{key}"
        if not isinstance(key, str) or not key.strip():
            raise CatalogueError("Behaviour names must be non-empty strings.")
        item = _require_mapping(raw, location)
        title = item.get("title")
        description = item.get("description")
        if not isinstance(title, str) or not title.strip():
            raise CatalogueError(f"{location}.title must be a non-empty string.")
        if not isinstance(description, str) or not description.strip():
            raise CatalogueError(f"{location}.description must be a non-empty string.")

        behaviours[key] = Behaviour(
            key=key,
            title=title,
            description=description,
            sources=_parse_group(item.get("sources", {}), f"{location}.sources"),
            transformations=_parse_group(
                item.get("transformations", {}), f"{location}.transformations"
            ),
            sinks=_parse_group(item.get("sinks", {}), f"{location}.sinks"),
            supporting_indicators=_parse_group(
                item.get("supporting_indicators", {}), f"{location}.supporting_indicators"
            ),
        )

    analysis = _require_mapping(root.get("analysis", {}), "catalogue.analysis")
    return Catalogue(version=version, behaviours=behaviours, analysis=analysis)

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


@dataclass(frozen=True)
class ApiIndicator:
    class_descriptor: str
    methods: tuple[str, ...]
    return_tainted: bool = False
    sink_arguments: tuple[int, ...] = ()
    tainted_arguments: tuple[int, ...] = ()
    mutates_receiver: bool = False
    sink_arguments_by_descriptor: tuple[tuple[str, tuple[int, ...]], ...] = ()

    def sink_arguments_for(self, descriptor: str) -> tuple[int, ...]:
        """Return overload-specific sink indexes, falling back to generic indexes."""
        configured = dict(self.sink_arguments_by_descriptor)
        return configured.get(descriptor, self.sink_arguments)


@dataclass(frozen=True)
class IndicatorGroup:
    permissions: tuple[str, ...] = ()
    strings: tuple[StringIndicator, ...] = ()
    apis: tuple[ApiIndicator, ...] = ()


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


def _require_mapping(value: Any, location: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CatalogueError(f"{location} must be a YAML mapping.")
    return value


def _parse_group(value: Any, location: str) -> IndicatorGroup:
    data = _require_mapping(value if value is not None else {}, location)

    permissions = data.get("permissions", [])
    if not isinstance(permissions, list) or not all(
        isinstance(item, str) and item.strip() for item in permissions
    ):
        raise CatalogueError(
            f"{location}.permissions must be a list of non-empty strings."
        )

    raw_strings = data.get("strings", [])
    if not isinstance(raw_strings, list) or not all(
        isinstance(item, str) and item.strip() for item in raw_strings
    ):
        raise CatalogueError(
            f"{location}.strings must be a list of non-empty strings."
        )
    strings = tuple(StringIndicator(value=item) for item in raw_strings)

    raw_apis = data.get("apis", [])
    if not isinstance(raw_apis, list):
        raise CatalogueError(f"{location}.apis must be a list.")

    apis: list[ApiIndicator] = []
    for index, raw in enumerate(raw_apis):
        item_location = f"{location}.apis[{index}]"
        item = _require_mapping(raw, item_location)
        class_descriptor = item.get("class")
        methods = item.get("methods")

        if not isinstance(class_descriptor, str) or not class_descriptor.strip():
            raise CatalogueError(
                f"{item_location}.class must be a non-empty string."
            )
        if not isinstance(methods, list) or not methods or not all(
            isinstance(method, str) and method.strip() for method in methods
        ):
            raise CatalogueError(
                f"{item_location}.methods must be a non-empty list of strings."
            )

        return_tainted = item.get("return_tainted", False)
        if not isinstance(return_tainted, bool):
            raise CatalogueError(f"{item_location}.return_tainted must be a boolean.")
        sink_arguments = item.get("sink_arguments", [])
        if not isinstance(sink_arguments, list) or not all(
            isinstance(index, int) and not isinstance(index, bool) and index >= 0
            for index in sink_arguments
        ):
            raise CatalogueError(f"{item_location}.sink_arguments must be a list of non-negative integers.")
        tainted_arguments = item.get("tainted_arguments", [])
        if not isinstance(tainted_arguments, list) or not all(
            isinstance(index, int) and not isinstance(index, bool) and index >= 0
            for index in tainted_arguments
        ):
            raise CatalogueError(f"{item_location}.tainted_arguments must be a list of non-negative integers.")
        mutates_receiver = item.get("mutates_receiver", False)
        if not isinstance(mutates_receiver, bool):
            raise CatalogueError(f"{item_location}.mutates_receiver must be a boolean.")
        raw_overloads = item.get("sink_arguments_by_descriptor", {})
        if not isinstance(raw_overloads, dict):
            raise CatalogueError(f"{item_location}.sink_arguments_by_descriptor must be a mapping.")
        overloads = []
        for descriptor, indexes in raw_overloads.items():
            if not isinstance(descriptor, str) or not descriptor.startswith("("):
                raise CatalogueError(f"{item_location}.sink_arguments_by_descriptor keys must be method descriptors.")
            if not isinstance(indexes, list) or not all(
                isinstance(index, int) and not isinstance(index, bool) and index >= 0
                for index in indexes
            ):
                raise CatalogueError(f"{item_location}.sink_arguments_by_descriptor values must be lists of non-negative integers.")
            overloads.append((descriptor, tuple(indexes)))
        apis.append(ApiIndicator(
            class_descriptor, tuple(methods), return_tainted, tuple(sink_arguments),
            tuple(tainted_arguments), mutates_receiver, tuple(overloads)
        ))

    return IndicatorGroup(
        permissions=tuple(permissions),
        strings=strings,
        apis=tuple(apis),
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
                item.get("supporting_indicators", {}),
                f"{location}.supporting_indicators",
            ),
        )

    analysis = _require_mapping(root.get("analysis", {}), "catalogue.analysis")
    return Catalogue(version=version, behaviours=behaviours, analysis=analysis)

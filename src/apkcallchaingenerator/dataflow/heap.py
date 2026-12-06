"""Conservative heap abstractions for field and collection taint propagation.

Locations use receiver tokens supplied by the analysis engine. This module
does not infer object identity from class names or claim points-to precision.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, order=True)
class FieldLocation:
    owner: str
    name: str
    descriptor: str
    receiver: str | None = None

    @property
    def is_static(self) -> bool:
        return self.receiver is None


@dataclass(frozen=True, order=True)
class CollectionLocation:
    container: str
    slot: str = "*"


@dataclass
class HeapTaint:
    """Monotone may-taint store shared across method analyses."""

    fields: dict[FieldLocation, bool] = field(default_factory=dict)
    collections: dict[CollectionLocation, bool] = field(default_factory=dict)
    field_origins: dict[FieldLocation, set[str]] = field(default_factory=dict)
    collection_origins: dict[CollectionLocation, set[str]] = field(default_factory=dict)
    revision: int = 0

    def write_field(self, location: FieldLocation, tainted: bool, origins=()) -> bool:
        """Join a field write and its source provenance into the heap."""
        old = self.fields.get(location, False)
        previous = set(self.field_origins.get(location, set()))
        self.fields[location] = old or tainted
        self.field_origins.setdefault(location, set()).update(origins)
        changed = self.fields[location] != old or self.field_origins[location] != previous
        if changed:
            self.revision += 1
        return changed

    def read_field(self, location: FieldLocation) -> bool:
        return bool(self.read_field_origins(location)) or (
            self.fields.get(location, False)
            or (location.receiver is not None and self.fields.get(
                FieldLocation(location.owner, location.name, location.descriptor), False
            ))
        )

    def read_field_origins(self, location: FieldLocation) -> frozenset[str]:
        origins = set(self.field_origins.get(location, set()))
        if location.receiver is not None:
            summary = FieldLocation(location.owner, location.name, location.descriptor)
            origins.update(self.field_origins.get(summary, set()))
        return frozenset(origins)

    def store_collection(
        self, container: str, tainted: bool, slot: str = "*", origins=()
    ) -> bool:
        """Join precise-slot and container-summary taint.

        Slot precision is retained for diagnostics, while the aggregate
        summary conservatively covers unknown keys, aliases, and lookups.
        """
        locations = {CollectionLocation(container, slot), CollectionLocation(container, "*")}
        changed = False
        for location in locations:
            old = self.collections.get(location, False)
            previous = set(self.collection_origins.get(location, set()))
            self.collections[location] = old or tainted
            self.collection_origins.setdefault(location, set()).update(origins)
            if self.collections[location] != old or self.collection_origins[location] != previous:
                changed = True
        if changed:
            self.revision += 1
        return changed

    def load_collection(self, container: str, slot: str = "*") -> bool:
        return bool(self.load_collection_origins(container, slot)) or (
            self.collections.get(CollectionLocation(container, slot), False)
            or self.collections.get(CollectionLocation(container, "*"), False)
        )

    def load_collection_origins(self, container: str, slot: str = "*") -> frozenset[str]:
        origins = set(self.collection_origins.get(CollectionLocation(container, slot), set()))
        origins.update(self.collection_origins.get(CollectionLocation(container, "*"), set()))
        return frozenset(origins)

"""Conservative heap abstractions for field and collection taint propagation.

Locations deliberately use allocation-site/receiver tokens supplied by the
analysis engine. This module does not infer object identity from class names.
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

    def write_field(self, location: FieldLocation, tainted: bool) -> bool:
        """Join a field write into the heap; return whether state changed."""
        old = self.fields.get(location, False)
        new = old or tainted
        self.fields[location] = new
        return new != old

    def read_field(self, location: FieldLocation) -> bool:
        """Read a field, conservatively joining an unknown receiver summary."""
        if self.fields.get(location, False):
            return True
        if location.receiver is not None:
            summary = FieldLocation(location.owner, location.name, location.descriptor)
            return self.fields.get(summary, False)
        return False

    def store_collection(
        self, container: str, tainted: bool, slot: str = "*"
    ) -> bool:
        """Store taint in a collection slot; unknown slots join at '*'.
        
        A tainted key or value can conservatively taint the collection's
        aggregate summary. The caller decides which operands are relevant.
        """
        location = CollectionLocation(container, slot)
        old = self.collections.get(location, False)
        new = old or tainted
        self.collections[location] = new
        return new != old

    def load_collection(self, container: str, slot: str = "*") -> bool:
        """Read a slot, falling back to the aggregate collection summary."""
        return (
            self.collections.get(CollectionLocation(container, slot), False)
            or self.collections.get(CollectionLocation(container, "*"), False)
        )

"""Structured, source-linked evidence emitted by static data-flow analysis."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any

from apkcallchaingenerator.smali.parser import MethodDefinition, MethodReference


class FlowRelation(StrEnum):
    SOURCE = "source"
    REGISTER_COPY = "register_copy"
    ARGUMENT = "argument"
    RETURN = "return"
    FIELD_WRITE = "field_write"
    FIELD_READ = "field_read"
    COLLECTION_STORE = "collection_store"
    COLLECTION_LOAD = "collection_load"
    TRANSFORMATION = "transformation"
    CONTROL_FLOW = "control_flow"
    SINK = "sink"


@dataclass(frozen=True)
class EvidenceLocation:
    smali_file: str
    class_descriptor: str
    method_name: str
    method_descriptor: str
    line_number: int
    registers: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvidenceStep:
    step_id: str
    relation: FlowRelation
    location: EvidenceLocation
    description: str
    input_step_ids: tuple[str, ...] = ()
    certainty: str = "may"


@dataclass(frozen=True)
class DataFlowEvidence:
    behaviour: str
    source: EvidenceStep
    sink: EvidenceStep
    steps: tuple[EvidenceStep, ...]
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-compatible evidence without losing source locations."""
        return asdict(self)


def location_for(
    method: MethodDefinition, line_number: int, registers: tuple[str, ...] = ()
) -> EvidenceLocation:
    """Build a stable source location for an instruction in a parsed method."""
    reference: MethodReference = method.method
    return EvidenceLocation(
        smali_file=method.smali_file,
        class_descriptor=reference.class_descriptor,
        method_name=reference.name,
        method_descriptor=reference.descriptor,
        line_number=line_number,
        registers=registers,
    )

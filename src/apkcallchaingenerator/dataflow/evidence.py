"""Structured, source-linked evidence emitted by static data-flow analysis."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Iterable

from apkcallchaingenerator.smali.parser import MethodDefinition, MethodReference


class FlowRelation(str, Enum):
    SOURCE = "source"
    REGISTER_COPY = "register_copy"
    ARGUMENT = "argument"
    RETURN = "return"
    FIELD_WRITE = "field_write"
    FIELD_READ = "field_read"
    COLLECTION_STORE = "collection_store"
    COLLECTION_LOAD = "collection_load"
    ARRAY_STORE = "array_store"
    ARRAY_LOAD = "array_load"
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



@dataclass(frozen=True)
class EvidenceSnippet:
    """Small source-linked instruction window supplied to downstream reviewers."""

    location: EvidenceLocation
    instructions: tuple[tuple[int, str], ...]


def extract_relevant_instructions(
    methods: Iterable[MethodDefinition],
    evidence: DataFlowEvidence,
    *,
    context_instructions: int = 2,
) -> tuple[EvidenceSnippet, ...]:
    """Extract only instruction windows around evidence locations.

    Windows are selected by exact file, class, method, and descriptor identity;
    the output remains traceable to original Smali line numbers.
    """
    if context_instructions < 0:
        raise ValueError("context_instructions cannot be negative.")
    requested: dict[tuple[str, str, str, str], list[EvidenceLocation]] = {}
    for step in evidence.steps:
        key = (step.location.smali_file, step.location.class_descriptor,
               step.location.method_name, step.location.method_descriptor)
        requested.setdefault(key, []).append(step.location)
    snippets = []
    seen = set()
    for method in methods:
        key = (method.smali_file, method.method.class_descriptor,
               method.method.name, method.method.descriptor)
        locations = requested.get(key, ())
        for location in locations:
            location_key = (key, location.line_number)
            if location_key in seen:
                continue
            line_indexes = [
                index for index, instruction in enumerate(method.instructions)
                if instruction.line_number == location.line_number
            ]
            if not line_indexes:
                continue
            seen.add(location_key)
            center = line_indexes[0]
            start = max(0, center - context_instructions)
            end = min(len(method.instructions), center + context_instructions + 1)
            selected = tuple(
                (instruction.line_number,
                 instruction.opcode + (" " + ", ".join(instruction.operands)
                                       if instruction.operands else ""))
                for instruction in method.instructions[start:end]
                if instruction.opcode != "label"
            )
            snippets.append(EvidenceSnippet(location, selected))
    return tuple(snippets)

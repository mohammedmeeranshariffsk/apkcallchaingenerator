"""Instruction-level control-flow graph construction for Smali methods.

Switch payload and exception-handler targets are supplied explicitly because
the basic Smali parser intentionally treats assembler directives as metadata.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence

from apkcallchaingenerator.smali.parser import SmaliInstruction


@dataclass(frozen=True)
class ControlFlowGraph:
    entry: int | None
    executable: tuple[int, ...]
    successors: dict[int, frozenset[int]]
    predecessors: dict[int, frozenset[int]]
    reachable: frozenset[int]


def build_control_flow_graph(
    instructions: Sequence[SmaliInstruction],
    *,
    switch_targets: Mapping[int, Sequence[str]] | None = None,
    exception_edges: Mapping[int, Sequence[str]] | None = None,
) -> ControlFlowGraph:
    """Build CFG edges for fallthrough, conditional/unconditional branches,
    switch payload targets, and caller-supplied exception-handler targets.

    Keys in switch_targets and exception_edges are instruction indexes; values
    are Smali labels. Unknown labels are ignored rather than guessed.
    """
    executable = tuple(i for i, ins in enumerate(instructions) if ins.opcode != "label")
    labels: dict[str, int] = {}
    for pos, ins in enumerate(instructions):
        if ins.opcode == "label" and ins.operands:
            target = next((i for i in executable if i > pos), None)
            if target is not None:
                labels[ins.operands[0]] = target
    next_index = {
        index: executable[pos + 1] if pos + 1 < len(executable) else None
        for pos, index in enumerate(executable)
    }
    successors: dict[int, set[int]] = {index: set() for index in executable}
    switch_targets = switch_targets or {}
    exception_edges = exception_edges or {}

    for index in executable:
        ins = instructions[index]
        op = ins.opcode
        fallthrough = next_index[index]
        if op.startswith("goto"):
            successors[index].update(
                labels[label]
                for label in ins.operands
                if label in labels and label.startswith(":")
            )
        elif op.startswith("if-"):
            successors[index].update(
                labels[label]
                for label in ins.operands
                if label in labels and label.startswith(":")
            )
            if fallthrough is not None:
                successors[index].add(fallthrough)
        elif op in {"packed-switch", "sparse-switch"}:
            successors[index].update(
                labels[label]
                for label in switch_targets.get(index, ())
                if label in labels
            )
            if fallthrough is not None:
                successors[index].add(fallthrough)
        elif not op.startswith(("return", "throw")) and fallthrough is not None:
            successors[index].add(fallthrough)

        successors[index].update(
            labels[label]
            for label in exception_edges.get(index, ())
            if label in labels
        )

    predecessors = {index: set() for index in executable}
    for source, targets in successors.items():
        for target in targets:
            predecessors[target].add(source)

    entry = executable[0] if executable else None
    reachable: set[int] = set()
    pending = [entry] if entry is not None else []
    while pending:
        current = pending.pop()
        if current in reachable:
            continue
        reachable.add(current)
        pending.extend(successors[current] - reachable)

    return ControlFlowGraph(
        entry=entry,
        executable=executable,
        successors={key: frozenset(value) for key, value in successors.items()},
        predecessors={key: frozenset(value) for key, value in predecessors.items()},
        reachable=frozenset(reachable),
    )

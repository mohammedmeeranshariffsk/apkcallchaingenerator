"""Control-flow-aware intraprocedural register taint analysis for Smali methods.

A forward may-taint worklist follows conditional branches and unions taint at
join points. Inter-method, field, collection, and general expression
propagation remain separate analysis stages.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Iterable

from apkcallchaingenerator.smali.parser import MethodDefinition, MethodReference

_MOVE_RESULT_OPCODES = {"move-result", "move-result-object", "move-result-wide"}
_STRING_BUILDER = "Ljava/lang/StringBuilder;"


@dataclass(frozen=True)
class RegisterTaintStep:
    """A source or propagation event in the taint trace."""

    line_number: int
    opcode: str
    destination_register: str
    source_register: str | None
    reason: str


@dataclass(frozen=True)
class RegisterTaintResult:
    """Registers tainted at at least one reachable method exit."""

    method: MethodReference
    tainted_registers: frozenset[str]
    steps: tuple[RegisterTaintStep, ...]


def _first_register(operand: str) -> str | None:
    value = operand.strip()
    return value if value.startswith(("v", "p")) and value[1:].isdigit() else None


def _control_flow(instructions):
    """Return executable indexes and instruction-level control-flow edges."""
    executable = tuple(i for i, item in enumerate(instructions) if item.opcode != "label")
    label_targets = {}
    for index, item in enumerate(instructions):
        if item.opcode == "label" and item.operands:
            target = next((candidate for candidate in executable if candidate > index), None)
            if target is not None:
                label_targets[item.operands[0]] = target

    following = {
        current: executable[pos + 1] if pos + 1 < len(executable) else None
        for pos, current in enumerate(executable)
    }
    successors = {}
    for index in executable:
        item = instructions[index]
        opcode = item.opcode
        next_index = following[index]
        edges = set()
        if opcode.startswith("goto"):
            target = next((part for part in item.operands if part.startswith(":")), None)
            if target in label_targets:
                edges.add(label_targets[target])
        elif opcode.startswith("if-"):
            target = next((part for part in reversed(item.operands) if part.startswith(":")), None)
            if target in label_targets:
                edges.add(label_targets[target])
            if next_index is not None:
                edges.add(next_index)
        elif not opcode.startswith(("return", "throw")) and next_index is not None:
            edges.add(next_index)
        successors[index] = edges
    return executable, successors


def _invocation_result_taint(index, instructions, invocations, source_lines, state):
    """Check whether the invoke immediately before move-result returns tainted data."""
    if index == 0:
        return False, "", None
    previous = instructions[index - 1]
    invocation = invocations.get(previous.line_number)
    if invocation is None:
        return False, "", None
    if previous.line_number in source_lines:
        return True, "source_return_value", None

    target = invocation.target
    registers = invocation.registers
    if target.class_descriptor == _STRING_BUILDER and registers:
        receiver = registers[0]
        if target.name == "append":
            source = next((r for r in registers[1:] if r in state), None)
            if receiver in state or source is not None:
                return True, "string_builder_append_result", source or receiver
        elif target.name == "toString" and receiver in state:
            return True, "string_builder_to_string", receiver
    return False, "", None


def _transfer(index, instructions, invocations, source_lines, incoming):
    item = instructions[index]
    opcode, operands = item.opcode, item.operands
    state = set(incoming)
    events = []

    if opcode in _MOVE_RESULT_OPCODES and operands:
        destination = _first_register(operands[0])
        if destination:
            tainted, reason, source = _invocation_result_taint(
                index, instructions, invocations, source_lines, incoming
            )
            if tainted:
                state.add(destination)
                events.append(RegisterTaintStep(item.line_number, opcode, destination, source, reason))
            else:
                state.discard(destination)
        return state, events

    invocation = invocations.get(item.line_number)
    if invocation is not None:
        target, registers = invocation.target, invocation.registers
        if target.class_descriptor == _STRING_BUILDER and registers and target.name == "append":
            receiver = registers[0]
            source = next((r for r in registers[1:] if r in state), None)
            if receiver in state or source is not None:
                if receiver not in state:
                    state.add(receiver)
                    events.append(RegisterTaintStep(
                        item.line_number, opcode, receiver, source, "string_builder_append"
                    ))
        return state, events

    if opcode.startswith("move") and not opcode.startswith("move-result") and len(operands) >= 2:
        destination, source = _first_register(operands[0]), _first_register(operands[1])
        if destination and source:
            if source in state:
                state.add(destination)
                reason = "register_copy"
            else:
                state.discard(destination)
                reason = "overwrite_from_untainted_register"
            events.append(RegisterTaintStep(item.line_number, opcode, destination, source, reason))
        return state, events

    writes_first = opcode.startswith((
        "const", "new-instance", "new-array", "iget", "sget", "aget",
        "array-length", "instance-of", "cmp", "add-", "sub-", "mul-",
        "div-", "rem-", "and-", "or-", "xor-", "shl-", "shr-",
        "ushr-", "neg-", "not-", "int-to-", "long-to-", "float-to-",
        "double-to-",
    ))
    if writes_first and operands:
        destination = _first_register(operands[0])
        if destination:
            state.discard(destination)
    return state, events


def analyze_register_taint(
    method: MethodDefinition,
    source_invocation_lines: Iterable[int],
) -> RegisterTaintResult:
    """Track source returns through branches, register moves, and StringBuilder.

    This is a conservative may-taint analysis: at a control-flow join, a
    register is tainted if it is tainted on any incoming path.
    """
    source_lines = set(source_invocation_lines)
    invocations = {item.line_number: item for item in method.invocations}
    unknown = source_lines - set(invocations)
    if unknown:
        raise ValueError(
            "Source line(s) are not invocation instructions in this method: "
            + ", ".join(str(line) for line in sorted(unknown))
        )

    instructions = method.instructions
    executable, successors = _control_flow(instructions)
    if not executable:
        return RegisterTaintResult(method.method, frozenset(), ())

    # Restrict analysis to blocks reachable from the method entry.
    entry = executable[0]
    reachable, pending = set(), [entry]
    while pending:
        current = pending.pop()
        if current in reachable:
            continue
        reachable.add(current)
        pending.extend(successors[current] - reachable)

    predecessors = {index: set() for index in reachable}
    for source in reachable:
        for target in successors[source] & reachable:
            predecessors[target].add(source)

    incoming = {index: set() for index in reachable}
    outgoing = {index: set() for index in reachable}
    worklist = deque(sorted(reachable))
    queued = set(reachable)

    while worklist:
        index = worklist.popleft()
        queued.discard(index)
        merged = set()
        if index != entry:
            for predecessor in predecessors[index]:
                merged.update(outgoing[predecessor])
        incoming[index] = merged
        new_out, _ = _transfer(index, instructions, invocations, source_lines, merged)
        if new_out != outgoing[index]:
            outgoing[index] = new_out
            for target in successors[index] & reachable:
                if target not in queued:
                    worklist.append(target)
                    queued.add(target)

    exit_taint = set()
    for index in reachable:
        if not (successors[index] & reachable):
            exit_taint.update(outgoing[index])

    events, seen = [], set()
    for index in sorted(reachable):
        _, node_events = _transfer(
            index, instructions, invocations, source_lines, incoming[index]
        )
        for event in node_events:
            if event not in seen:
                events.append(event)
                seen.add(event)

    return RegisterTaintResult(
        method=method.method,
        tainted_registers=frozenset(exit_taint),
        steps=tuple(sorted(events, key=lambda step: (step.line_number, step.reason))),
    )

"""Intraprocedural register-level taint propagation for Smali methods.

This stage follows source-call return values through register moves and a small
set of known mutable-string operations (StringBuilder.append/toString).
Inter-method, field, collection, and general expression propagation remain
separate analysis stages.
"""

from __future__ import annotations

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
    """Registers still tainted at method exit and the propagation evidence."""

    method: MethodReference
    tainted_registers: frozenset[str]
    steps: tuple[RegisterTaintStep, ...]


def _first_register(operand: str) -> str | None:
    value = operand.strip()
    if value.startswith(("v", "p")) and value[1:].isdigit():
        return value
    return None


def _is_move_instruction(opcode: str) -> bool:
    return opcode.startswith("move") and not opcode.startswith("move-result")


def analyze_register_taint(
    method: MethodDefinition,
    source_invocation_lines: Iterable[int],
) -> RegisterTaintResult:
    """Track source return values through moves and StringBuilder operations.

    Source invocations are identified by Smali line number. Their return values
    are tainted only when followed by a move-result instruction. For
    StringBuilder, a tainted append argument taints the builder receiver and
    the append return value; toString then taints its returned String register.
    """
    source_lines = set(source_invocation_lines)
    invocations = {item.line_number: item for item in method.invocations}
    unknown_sources = source_lines - set(invocations)
    if unknown_sources:
        raise ValueError(
            "Source line(s) are not invocation instructions in this method: "
            + ", ".join(str(line) for line in sorted(unknown_sources))
        )

    tainted: set[str] = set()
    steps: list[RegisterTaintStep] = []
    pending_result_tainted = False
    pending_result_reason = ""

    for instruction in method.instructions:
        opcode = instruction.opcode
        operands = instruction.operands

        if opcode in _MOVE_RESULT_OPCODES and operands:
            destination = _first_register(operands[0])
            if destination:
                if pending_result_tainted:
                    tainted.add(destination)
                    steps.append(
                        RegisterTaintStep(
                            instruction.line_number, opcode, destination, None,
                            pending_result_reason,
                        )
                    )
                else:
                    tainted.discard(destination)
            pending_result_tainted = False
            pending_result_reason = ""
            continue

        # Any executable instruction other than move-result consumes the
        # pending result state from the preceding invoke.
        pending_result_tainted = False
        pending_result_reason = ""

        if instruction.line_number in invocations:
            invocation = invocations[instruction.line_number]
            registers = invocation.registers
            target = invocation.target

            if instruction.line_number in source_lines:
                pending_result_tainted = True
                pending_result_reason = "source_return_value"
                continue

            if target.class_descriptor == _STRING_BUILDER and registers:
                receiver = registers[0]
                if target.name == "append":
                    tainted_argument = any(register in tainted for register in registers[1:])
                    if receiver in tainted or tainted_argument:
                        if receiver not in tainted:
                            tainted.add(receiver)
                            steps.append(
                                RegisterTaintStep(
                                    instruction.line_number, opcode, receiver,
                                    next((r for r in registers[1:] if r in tainted), None),
                                    "string_builder_append",
                                )
                            )
                        pending_result_tainted = True
                        pending_result_reason = "string_builder_append_result"
                elif target.name == "toString" and receiver in tainted:
                    pending_result_tainted = True
                    pending_result_reason = "string_builder_to_string"
            continue

        if _is_move_instruction(opcode) and len(operands) >= 2:
            destination = _first_register(operands[0])
            source = _first_register(operands[1])
            if destination and source:
                if source in tainted:
                    tainted.add(destination)
                    reason = "register_copy"
                else:
                    tainted.discard(destination)
                    reason = "overwrite_from_untainted_register"
                steps.append(
                    RegisterTaintStep(
                        instruction.line_number, opcode, destination, source, reason
                    )
                )
            continue

        # These instruction families write their first register operand.
        # Heap reads and general arithmetic are not yet taint transfer rules.
        writes_first_register = opcode.startswith(
            (
                "const", "new-instance", "new-array", "iget", "sget", "aget",
                "array-length", "instance-of", "cmp", "add-", "sub-", "mul-",
                "div-", "rem-", "and-", "or-", "xor-", "shl-", "shr-",
                "ushr-", "neg-", "not-", "int-to-", "long-to-", "float-to-",
                "double-to-",
            )
        )
        if writes_first_register and operands:
            destination = _first_register(operands[0])
            if destination:
                tainted.discard(destination)

    return RegisterTaintResult(
        method=method.method,
        tainted_registers=frozenset(tainted),
        steps=tuple(steps),
    )

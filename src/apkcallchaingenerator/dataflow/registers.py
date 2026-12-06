"""Intraprocedural register-level taint propagation for Smali methods.

This first analysis stage follows source-call return values through Dalvik
register move instructions. Inter-method, field, collection, and general
expression propagation are intentionally handled by later stages.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from apkcallchaingenerator.smali.parser import MethodDefinition, MethodReference


_MOVE_RESULT_OPCODES = {"move-result", "move-result-object", "move-result-wide"}


@dataclass(frozen=True)
class RegisterTaintStep:
    """A source or register-copy event in the taint trace."""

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
    """Track values returned by selected source invokes through register moves.

    A source invocation is identified by its Smali line number. Its return value
    becomes tainted only when the immediately following executable instruction
    is a move-result variant, as required by Dalvik bytecode.
    """
    source_lines = set(source_invocation_lines)
    invocation_lines = {item.line_number for item in method.invocations}
    unknown_sources = source_lines - invocation_lines
    if unknown_sources:
        raise ValueError(
            "Source line(s) are not invocation instructions in this method: "
            + ", ".join(str(line) for line in sorted(unknown_sources))
        )

    tainted: set[str] = set()
    steps: list[RegisterTaintStep] = []
    pending_source_result = False

    for instruction in method.instructions:
        opcode = instruction.opcode
        operands = instruction.operands

        if pending_source_result:
            if opcode in _MOVE_RESULT_OPCODES and operands:
                destination = _first_register(operands[0])
                if destination:
                    tainted.add(destination)
                    steps.append(
                        RegisterTaintStep(
                            line_number=instruction.line_number,
                            opcode=opcode,
                            destination_register=destination,
                            source_register=None,
                            reason="source_return_value",
                        )
                    )
                pending_source_result = False
                continue
            pending_source_result = False

        if instruction.line_number in source_lines:
            pending_source_result = True
            continue

        if opcode in _MOVE_RESULT_OPCODES and operands:
            destination = _first_register(operands[0])
            if destination:
                tainted.discard(destination)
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
                        line_number=instruction.line_number,
                        opcode=opcode,
                        destination_register=destination,
                        source_register=source,
                        reason=reason,
                    )
                )

        # These instruction families write their first register operand.
        # They do not yet propagate taint through arithmetic or heap reads;
        # they must at least invalidate an older value in the destination.
        writes_first_register = opcode.startswith(
            (
                "const",
                "new-instance",
                "new-array",
                "iget",
                "sget",
                "aget",
                "array-length",
                "instance-of",
                "cmp",
                "add-",
                "sub-",
                "mul-",
                "div-",
                "rem-",
                "and-",
                "or-",
                "xor-",
                "shl-",
                "shr-",
                "ushr-",
                "neg-",
                "not-",
                "int-to-",
                "long-to-",
                "float-to-",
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

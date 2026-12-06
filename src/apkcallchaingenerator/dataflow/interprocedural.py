"""Map Smali invocation registers to a callee's parameter registers."""

from __future__ import annotations

import re
from dataclasses import dataclass

from apkcallchaingenerator.smali.parser import Invocation, MethodDefinition

_RANGE_RE = re.compile(r"^([vp])(\d+)\s*\.\.\s*([vp])(\d+)$")


@dataclass(frozen=True)
class ArgumentRegisterBinding:
    """One logical argument (or receiver) mapped across a method boundary."""

    parameter_index: int | None
    caller_registers: tuple[str, ...]
    callee_registers: tuple[str, ...]
    is_receiver: bool = False


def _parameter_widths(descriptor: str) -> tuple[int, ...]:
    """Parse parameter types from a JVM/Smali method descriptor."""
    if not descriptor.startswith("(") or ")" not in descriptor:
        raise ValueError(f"Invalid method descriptor: {descriptor}")

    end = descriptor.index(")")
    value = descriptor[1:end]
    widths: list[int] = []
    index = 0
    while index < len(value):
        is_array = False
        while index < len(value) and value[index] == "[":
            is_array = True
            index += 1
        if index >= len(value):
            raise ValueError(f"Invalid parameter descriptor: {descriptor}")
        kind = value[index]
        if kind == "L":
            terminator = value.find(";", index)
            if terminator < 0:
                raise ValueError(f"Invalid parameter descriptor: {descriptor}")
            index = terminator + 1
            widths.append(1)
        elif kind in "ZBSCIF":
            index += 1
            widths.append(1)
        elif kind in "JD":
            index += 1
            widths.append(1 if is_array else 2)
        else:
            raise ValueError(f"Unsupported parameter descriptor: {descriptor}")
    return tuple(widths)


def _expand_invocation_registers(registers: tuple[str, ...]) -> tuple[str, ...]:
    expanded: list[str] = []
    for register in registers:
        match = _RANGE_RE.match(register.strip())
        if not match:
            expanded.append(register.strip())
            continue
        prefix, first, end_prefix, last = match.groups()
        start_number, end_number = int(first), int(last)
        if prefix != end_prefix or end_number < start_number:
            raise ValueError(f"Invalid invoke register range: {register}")
        expanded.extend(f"{prefix}{number}" for number in range(start_number, end_number + 1))
    return tuple(expanded)


def map_invocation_arguments(
    invocation: Invocation,
    callee: MethodDefinition,
) -> tuple[ArgumentRegisterBinding, ...]:
    """Map each invoke register to the corresponding callee p-register.

    The callee definition determines whether a receiver is present. Wide
    primitive parameters consume two register words, as required by Smali.
    """
    if invocation.target != callee.method:
        raise ValueError("Invocation target does not match the supplied callee")

    caller_registers = _expand_invocation_registers(invocation.registers)
    is_static = "static" in callee.access_flags
    widths = _parameter_widths(callee.method.descriptor)
    expected_words = sum(widths) + (0 if is_static else 1)
    if len(caller_registers) != expected_words:
        raise ValueError(
            f"Invocation supplies {len(caller_registers)} register word(s); "
            f"callee requires {expected_words}"
        )

    bindings: list[ArgumentRegisterBinding] = []
    cursor = 0
    if not is_static:
        bindings.append(ArgumentRegisterBinding(
            parameter_index=None,
            caller_registers=(caller_registers[0],),
            callee_registers=("p0",),
            is_receiver=True,
        ))
        cursor = 1

    parameter_register = cursor
    for parameter_index, width in enumerate(widths):
        caller_words = caller_registers[cursor:cursor + width]
        callee_words = tuple(f"p{parameter_register + offset}" for offset in range(width))
        bindings.append(ArgumentRegisterBinding(
            parameter_index=parameter_index,
            caller_registers=caller_words,
            callee_registers=callee_words,
        ))
        cursor += width
        parameter_register += width

    return tuple(bindings)



def canonicalize_register(register: str, method: MethodDefinition) -> str:
    """Resolve a pN parameter alias to its equivalent vN frame register.

    If the Smali register frame size is unavailable, preserve the original
    parameter alias. Wide parameters occupy two words in the frame.
    """
    match = re.match(r"^p(\\d+)$", register)
    if not match or method.register_count is None:
        return register
    incoming_words = sum(_parameter_widths(method.method.descriptor))
    if "static" not in method.access_flags:
        incoming_words += 1
    first_parameter_word = method.register_count - incoming_words
    if first_parameter_word < 0:
        return register
    return f"v{first_parameter_word + int(match.group(1))}"

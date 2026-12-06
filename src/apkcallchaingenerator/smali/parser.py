"""Extract method definitions, instructions, and invocations from Smali."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


_CLASS_RE = re.compile(r"^\s*\.class\s+(?:[\w-]+\s+)*(L[^;]+;)\s*$")
_METHOD_RE = re.compile(
    r"^\s*\.method\s+(?P<flags>.*?)\s+(?P<name>[^\s(]+)(?P<descriptor>\(.*\).+)\s*$"
)
_INVOKE_RE = re.compile(
    r"^\s*(?P<opcode>invoke-[\w/-]+)\s+\{(?P<registers>[^}]*)\},\s*"
    r"(?P<owner>L[^;]+;)->(?P<name>[^\s(]+)(?P<descriptor>\(.*\).+)\s*$"
)
_INSTRUCTION_RE = re.compile(
    r"^\s*(?P<opcode>[a-z][\w/-]*)(?:\s+(?P<operands>[^#]+?))?\s*(?:#.*)?$"
)


class SmaliExtractionError(ValueError):
    """Raised when the Smali input directory cannot be processed."""


@dataclass(frozen=True)
class MethodReference:
    class_descriptor: str
    name: str
    descriptor: str


@dataclass(frozen=True)
class Invocation:
    opcode: str
    target: MethodReference
    registers: tuple[str, ...]
    line_number: int


@dataclass(frozen=True)
class SmaliInstruction:
    """One executable Smali instruction with its comma-separated operands."""

    opcode: str
    operands: tuple[str, ...]
    line_number: int


@dataclass(frozen=True)
class MethodDefinition:
    method: MethodReference
    access_flags: tuple[str, ...]
    smali_file: str
    start_line: int
    invocations: tuple[Invocation, ...]
    instructions: tuple[SmaliInstruction, ...] = field(default_factory=tuple)
    switch_payloads: tuple[tuple[str, tuple[str, ...]], ...] = ()
    exception_regions: tuple[tuple[str, str, str], ...] = ()
    register_count: int | None = None


def _split_registers(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


def parse_smali_file(path: str | Path, relative_to: str | Path | None = None) -> tuple[MethodDefinition, ...]:
    """Parse one Smali file, preserving instructions and invocation locations."""
    source = Path(path)
    try:
        lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise SmaliExtractionError(f"Could not read Smali file {source}: {exc}") from exc

    class_descriptor: str | None = None
    methods: list[MethodDefinition] = []
    current_method: MethodReference | None = None
    current_flags: tuple[str, ...] = ()
    current_start = 0
    current_invocations: list[Invocation] = []
    current_instructions: list[SmaliInstruction] = []
    current_switch_payloads: dict[str, list[str]] = {}
    current_exception_regions: list[tuple[str, str, str]] = []
    active_switch_payload: str | None = None
    current_register_count: int | None = None

    try:
        display_path = (source.relative_to(relative_to).as_posix() if relative_to else source.as_posix())
    except ValueError:
        display_path = str(source)

    for line_number, line in enumerate(lines, start=1):
        class_match = _CLASS_RE.match(line)
        if class_match and current_method is None:
            class_descriptor = class_match.group(1)
            continue

        if current_method is None:
            method_match = _METHOD_RE.match(line)
            if method_match:
                if class_descriptor is None:
                    raise SmaliExtractionError(
                        f"Method declaration appears before .class in {display_path}:{line_number}"
                    )
                current_method = MethodReference(
                    class_descriptor=class_descriptor,
                    name=method_match.group("name"),
                    descriptor=method_match.group("descriptor"),
                )
                current_flags = tuple(method_match.group("flags").split())
                current_start = line_number
                current_invocations = []
                current_instructions = []
                current_switch_payloads = {}
                current_exception_regions = []
                active_switch_payload = None
                current_register_count = None
            continue

        if line.strip() == ".end method":
            methods.append(
                MethodDefinition(
                    method=current_method,
                    access_flags=current_flags,
                    smali_file=display_path,
                    start_line=current_start,
                    invocations=tuple(current_invocations),
                    instructions=tuple(current_instructions),
                    switch_payloads=tuple(
                        (label, tuple(targets))
                        for label, targets in current_switch_payloads.items()
                    ),
                    exception_regions=tuple(current_exception_regions),
                    register_count=current_register_count,
                )
            )
            current_method = None
            current_flags = ()
            current_start = 0
            current_invocations = []
            current_instructions = []
            current_switch_payloads = {}
            current_exception_regions = []
            active_switch_payload = None
            current_register_count = None
            continue

        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(":"):
            if active_switch_payload is not None:
                current_switch_payloads.setdefault(active_switch_payload, []).append(stripped)
                continue
            current_instructions.append(
                SmaliInstruction(opcode="label", operands=(stripped,), line_number=line_number)
            )
            continue
        register_match = re.match(r"^\\.(locals|registers)\\s+(\\d+)$", stripped)
        if register_match:
            count = int(register_match.group(2))
            if register_match.group(1) == "registers":
                current_register_count = count
            else:
                descriptor = current_method.descriptor
                params = descriptor[descriptor.index("(") + 1:descriptor.index(")")]
                words = 0
                pos = 0
                while pos < len(params):
                    is_array = False
                    while pos < len(params) and params[pos] == "[":
                        is_array = True
                        pos += 1
                    kind = params[pos]
                    if kind == "L":
                        pos = params.index(";", pos) + 1
                        words += 1
                    else:
                        pos += 1
                        words += 2 if kind in "JD" and not is_array else 1
                if "static" not in current_flags:
                    words += 1
                current_register_count = count + words
            continue
        if stripped.startswith(".catch"):
            catch_match = re.search(
                r"\{\s*(:[\w$.-]+)\s+\.\.\s+(:[\w$.-]+)\s*\}\s+(:[\w$.-]+)$",
                stripped,
            )
            if catch_match:
                current_exception_regions.append(catch_match.groups())
            continue
        if stripped.startswith((".packed-switch", ".sparse-switch")):
            previous_label = next(
                (item.operands[0] for item in reversed(current_instructions)
                 if item.opcode == "label" and item.operands),
                None,
            )
            active_switch_payload = previous_label
            if active_switch_payload is not None:
                current_switch_payloads.setdefault(active_switch_payload, [])
            continue
        if stripped.startswith(".end packed-switch") or stripped.startswith(".end sparse-switch"):
            active_switch_payload = None
            continue
        if active_switch_payload is not None and "->" in stripped:
            target_match = re.search(r"->\s*(:[\w$.-]+)", stripped)
            if target_match:
                current_switch_payloads.setdefault(active_switch_payload, []).append(target_match.group(1))
            continue
        if stripped.startswith("."):
            continue

        invoke_match = _INVOKE_RE.match(line)
        if invoke_match:
            current_invocations.append(
                Invocation(
                    opcode=invoke_match.group("opcode"),
                    target=MethodReference(
                        class_descriptor=invoke_match.group("owner"),
                        name=invoke_match.group("name"),
                        descriptor=invoke_match.group("descriptor"),
                    ),
                    registers=_split_registers(invoke_match.group("registers")),
                    line_number=line_number,
                )
            )

        instruction_match = _INSTRUCTION_RE.match(line)
        if instruction_match:
            current_instructions.append(
                SmaliInstruction(
                    opcode=instruction_match.group("opcode"),
                    operands=_split_registers(instruction_match.group("operands") or ""),
                    line_number=line_number,
                )
            )

    if current_method is not None:
        raise SmaliExtractionError(
            f"Unterminated method {current_method.name} in {display_path}:{current_start}"
        )

    return tuple(methods)


def extract_smali_tree(root: str | Path) -> tuple[MethodDefinition, ...]:
    """Recursively extract methods from all Smali directories under a decoded APK."""
    directory = Path(root)
    if not directory.is_dir():
        raise SmaliExtractionError(f"Smali output directory not found: {directory}")

    smali_files = sorted(directory.rglob("*.smali"))
    if not smali_files:
        raise SmaliExtractionError(f"No .smali files found under: {directory}")

    methods: list[MethodDefinition] = []
    for smali_file in smali_files:
        methods.extend(parse_smali_file(smali_file, relative_to=directory))
    return tuple(methods)

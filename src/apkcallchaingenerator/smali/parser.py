"""Extract method definitions, instructions, and invocations from Smali."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from apkcallchaingenerator.stage_cache import (
    load_cached_value, save_cached_value, smali_tree_fingerprint,
)


_CLASS_RE = re.compile(r"^\s*\.class\s+(?:[\w-]+\s+)*(L[^;]+;)\s*$")
_IMPLEMENTS_RE = re.compile(r"^\s*\.implements\s+(L[^;]+;)\s*$")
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
    implemented_interfaces: tuple[str, ...] = field(default_factory=tuple)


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
    implemented_interfaces: list[str] = []
    methods: list[MethodDefinition] = []
    current_method: MethodReference | None = None
    current_flags: tuple[str, ...] = ()
    current_start = 0
    current_invocations: list[Invocation] = []
    current_instructions: list[SmaliInstruction] = []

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
            interface_match = _IMPLEMENTS_RE.match(line)
            if interface_match:
                implemented_interfaces.append(interface_match.group(1))
                continue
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
                    implemented_interfaces=tuple(implemented_interfaces),
                )
            )
            current_method = None
            current_flags = ()
            current_start = 0
            current_invocations = []
            current_instructions = []
            continue

        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(":"):
            current_instructions.append(
                SmaliInstruction(opcode="label", operands=(stripped,), line_number=line_number)
            )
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



def _method_to_cache(method: MethodDefinition) -> dict:
    return {
        "method": {
            "class_descriptor": method.method.class_descriptor,
            "name": method.method.name,
            "descriptor": method.method.descriptor,
        },
        "access_flags": list(method.access_flags),
        "smali_file": method.smali_file,
        "start_line": method.start_line,
        "invocations": [
            {
                "opcode": item.opcode,
                "target": {
                    "class_descriptor": item.target.class_descriptor,
                    "name": item.target.name,
                    "descriptor": item.target.descriptor,
                },
                "registers": list(item.registers),
                "line_number": item.line_number,
            }
            for item in method.invocations
        ],
        "instructions": [
            {"opcode": item.opcode, "operands": list(item.operands), "line_number": item.line_number}
            for item in method.instructions
        ],
        "implemented_interfaces": list(method.implemented_interfaces),
    }


def _method_from_cache(value: dict) -> MethodDefinition:
    return MethodDefinition(
        method=MethodReference(**value["method"]),
        access_flags=tuple(value["access_flags"]),
        smali_file=value["smali_file"],
        start_line=value["start_line"],
        invocations=tuple(
            Invocation(
                opcode=item["opcode"],
                target=MethodReference(**item["target"]),
                registers=tuple(item["registers"]),
                line_number=item["line_number"],
            )
            for item in value["invocations"]
        ),
        instructions=tuple(
            SmaliInstruction(
                opcode=item["opcode"],
                operands=tuple(item["operands"]),
                line_number=item["line_number"],
            )
            for item in value["instructions"]
        ),
        implemented_interfaces=tuple(value["implemented_interfaces"]),
    )


def extract_smali_tree_cached(
    root: str | Path,
    cache_dir: str | Path,
) -> tuple[tuple[MethodDefinition, ...], bool]:
    """Extract Smali methods, reusing a safe JSON cache keyed by file contents."""
    directory = Path(root)
    fingerprint = smali_tree_fingerprint(directory, version="smali-parser-v1")
    cache_path = Path(cache_dir) / f"{fingerprint}.json"
    cached = load_cached_value(cache_path, fingerprint)
    if isinstance(cached, list):
        try:
            return tuple(_method_from_cache(item) for item in cached), True
        except (KeyError, TypeError, ValueError):
            pass

    methods = extract_smali_tree(directory)
    save_cached_value(cache_path, fingerprint, [_method_to_cache(item) for item in methods])
    return methods, False

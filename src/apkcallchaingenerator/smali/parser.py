"""Extract method definitions and invoke instructions from Apktool Smali output."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


_CLASS_RE = re.compile(r"^\s*\.class\s+(?:[\w-]+\s+)*(L[^;]+;)\s*$")
_METHOD_RE = re.compile(
    r"^\s*\.method\s+(?P<flags>.*?)\s+(?P<name>[^\s(]+)(?P<descriptor>\(.*\).+)\s*$"
)
_INVOKE_RE = re.compile(
    r"^\s*(?P<opcode>invoke-[\w/-]+)\s+\{(?P<registers>[^}]*)\},\s*"
    r"(?P<owner>L[^;]+;)->(?P<name>[^\s(]+)(?P<descriptor>\(.*\).+)\s*$"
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
class MethodDefinition:
    method: MethodReference
    access_flags: tuple[str, ...]
    smali_file: str
    start_line: int
    invocations: tuple[Invocation, ...]


def _split_registers(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


def parse_smali_file(path: str | Path, relative_to: str | Path | None = None) -> tuple[MethodDefinition, ...]:
    """Parse one Smali file, preserving method owners and invocation locations."""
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
            continue

        if line.strip() == ".end method":
            methods.append(
                MethodDefinition(
                    method=current_method,
                    access_flags=current_flags,
                    smali_file=display_path,
                    start_line=current_start,
                    invocations=tuple(current_invocations),
                )
            )
            current_method = None
            current_flags = ()
            current_start = 0
            current_invocations = []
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

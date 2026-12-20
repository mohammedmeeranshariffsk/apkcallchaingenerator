"""Package bounded Smali method evidence for ranked candidate call chains.

This module extracts source text for methods already identified by the call
graph. It does not perform data-flow analysis or claim runtime execution.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Literal

from apkcallchaingenerator.behaviour_analysis import ApiIndicatorMatch
from apkcallchaingenerator.candidate_ranking import CandidatePathGroup
from apkcallchaingenerator.smali.parser import MethodDefinition, MethodReference
from apkcallchaingenerator.static_indicators import StaticIndicatorMatch


class EvidenceExtractionError(ValueError):
    """Raised when candidate method source cannot be safely extracted."""


@dataclass(frozen=True)
class MethodCodeEvidence:
    method: MethodReference
    smali_file: str
    start_line: int
    end_line: int
    code: str
    truncated: bool


@dataclass(frozen=True)
class ApiCallEvidence:
    role: str
    caller: MethodReference
    target: MethodReference
    opcode: str
    registers: tuple[str, ...]
    smali_file: str
    line_number: int


@dataclass(frozen=True)
class RouteCallEvidence:
    caller: MethodReference
    callee: MethodReference
    opcode: str
    registers: tuple[str, ...]
    smali_file: str
    line_number: int
    edge_kind: Literal["direct", "callback"] = "direct"


@dataclass(frozen=True)
class CandidateEvidence:
    behaviour_key: str
    rank: int
    heuristic_score: int
    methods: tuple[MethodCodeEvidence, ...]
    api_calls: tuple[ApiCallEvidence, ...]
    route_calls: tuple[RouteCallEvidence, ...]
    total_characters: int
    truncated: bool
    static_indicators: tuple[StaticIndicatorMatch, ...] = ()
    indicator_metadata: dict | None = None
    evidence_scope: str = "static_smali_source_and_package_indicators"


def _method_key(method: MethodReference) -> tuple[str, str, str]:
    return method.class_descriptor, method.name, method.descriptor


def _bounded_text(value: str, limit: int) -> tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    marker = "\n# ... evidence truncated by configured character limit ..."
    if limit <= len(marker):
        return value[:limit], True
    return value[: limit - len(marker)] + marker, True


def _read_method_source(
    root: Path,
    definition: MethodDefinition,
    cache: dict[Path, tuple[str, ...]],
) -> tuple[str, int]:
    relative_path = Path(definition.smali_file)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        raise EvidenceExtractionError(
            f"Unsafe Smali path for {definition.method.name}: {definition.smali_file}"
        )

    source = (root / relative_path).resolve()
    try:
        source.relative_to(root)
    except ValueError as exc:
        raise EvidenceExtractionError(
            f"Smali path escapes extraction root: {definition.smali_file}"
        ) from exc

    if source not in cache:
        try:
            cache[source] = tuple(source.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines())
        except OSError as exc:
            raise EvidenceExtractionError(
                f"Could not read Smali source {definition.smali_file}: {exc}"
            ) from exc

    lines = cache[source]
    if definition.start_line < 1 or definition.start_line > len(lines):
        raise EvidenceExtractionError(
            f"Invalid start line for {definition.method.name}: "
            f"{definition.smali_file}:{definition.start_line}"
        )

    start_index = definition.start_line - 1
    method_lines: list[str] = []
    end_line = 0
    for index in range(start_index, len(lines)):
        line = lines[index]
        method_lines.append(line)
        if line.strip() == ".end method":
            end_line = index + 1
            break

    if not end_line:
        raise EvidenceExtractionError(
            f"Could not find .end method for {definition.method.name} "
            f"in {definition.smali_file}:{definition.start_line}"
        )

    return "\n".join(method_lines), end_line


def _api_call(match: ApiIndicatorMatch) -> ApiCallEvidence:
    edge = match.invocation
    return ApiCallEvidence(
        role=match.role,
        caller=match.caller,
        target=edge.target,
        opcode=edge.opcode,
        registers=edge.registers,
        smali_file=edge.smali_file,
        line_number=edge.line_number,
    )


def build_candidate_evidence(
    smali_root: str | Path,
    method_definitions: Iterable[MethodDefinition],
    candidate: CandidatePathGroup,
    *,
    behaviour_key: str,
    max_method_chars: int | None = None,
    max_total_chars: int | None = None,
    static_indicators: Iterable[StaticIndicatorMatch] = (),
) -> CandidateEvidence:
    """Extract bounded source code and callsite metadata for one ranked route.

    Method order follows the candidate route. API callsites from every grouped
    source/sink variant and route-local supporting indicator are retained.
    Character limits are opt-in; by default every candidate method is included in full.
    """
    if max_method_chars is not None and max_method_chars < 1:
        raise ValueError("max_method_chars must be at least 1 when provided.")
    if max_total_chars is not None and max_total_chars < 1:
        raise ValueError("max_total_chars must be at least 1 when provided.")
    if not behaviour_key.strip():
        raise ValueError("behaviour_key must be a non-empty string.")

    root = Path(smali_root).resolve()
    if not root.is_dir():
        raise EvidenceExtractionError(f"Smali root directory not found: {root}")

    definitions = {
        definition.method: definition for definition in method_definitions
    }
    cache: dict[Path, tuple[str, ...]] = {}
    method_evidence: list[MethodCodeEvidence] = []
    remaining = max_total_chars
    any_truncated = False

    for method in candidate.methods:
        definition = definitions.get(method)
        if definition is None:
            raise EvidenceExtractionError(
                f"Method definition missing for {method.class_descriptor}->"
                f"{method.name}{method.descriptor}"
            )

        source, end_line = _read_method_source(root, definition, cache)
        method_limit = max_method_chars
        if remaining is not None:
            method_limit = remaining if method_limit is None else min(method_limit, remaining)
        bounded, was_truncated = (
            (source, False) if method_limit is None else _bounded_text(source, method_limit)
        )
        method_evidence.append(MethodCodeEvidence(
            method=method,
            smali_file=definition.smali_file,
            start_line=definition.start_line,
            end_line=end_line,
            code=bounded,
            truncated=was_truncated,
        ))
        if remaining is not None:
            remaining -= len(bounded)
        any_truncated = any_truncated or was_truncated
        if remaining is not None and remaining <= 0:
            if len(method_evidence) < len(candidate.methods):
                any_truncated = True
            break

    matches: dict[tuple, ApiCallEvidence] = {}
    all_matches = []
    for path in getattr(candidate, "paths", ()):
        all_matches.extend((path.source, path.sink))
    all_matches.extend(getattr(candidate, "transformation_matches", ()))
    all_matches.extend(getattr(candidate, "supporting_matches", ()))
    for match in all_matches:
        call = _api_call(match)
        key = (
            call.role, call.caller, call.target, call.smali_file, call.line_number
        )
        matches[key] = call
    api_calls = tuple(sorted(
        matches.values(),
        key=lambda call: (
            call.role, call.smali_file, call.line_number,
            _method_key(call.caller), _method_key(call.target),
        ),
    ))

    route_edges = {}
    for path in getattr(candidate, "paths", ()):
        for edge in path.call_edges:
            key = (
                edge.caller,
                edge.target,
                edge.smali_file,
                edge.line_number,
                edge.edge_kind,
            )
            route_edges[key] = RouteCallEvidence(
                caller=edge.caller,
                callee=edge.target,
                opcode=edge.opcode,
                registers=edge.registers,
                smali_file=edge.smali_file,
                line_number=edge.line_number,
                edge_kind=edge.edge_kind,
            )
    route_calls = tuple(sorted(
        route_edges.values(),
        key=lambda edge: (
            edge.smali_file, edge.line_number,
            _method_key(edge.caller), _method_key(edge.callee),
        ),
    ))

    static_matches = tuple(static_indicators)
    return CandidateEvidence(
        behaviour_key=behaviour_key,
        rank=candidate.rank,
        heuristic_score=candidate.score,
        methods=tuple(method_evidence),
        api_calls=api_calls,
        route_calls=route_calls,
        total_characters=sum(len(item.code) for item in method_evidence),
        truncated=any_truncated,
        static_indicators=static_matches,
        indicator_metadata=getattr(candidate, "indicator_metadata", None),
        evidence_scope=(
            "static_smali_source_and_package_indicators"
            if static_matches
            else "static_smali_source"
        ),
    )


def candidate_evidence_to_dict(evidence: CandidateEvidence) -> dict:
    """Convert candidate evidence to a JSON-serializable dictionary."""
    return asdict(evidence)

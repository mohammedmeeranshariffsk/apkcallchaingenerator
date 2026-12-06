""""Group and rank call-graph candidates before expensive downstream analysis.

Scores reflect static indicator correlation only. They do not represent data-flow
confidence or prove that SMS content reaches a network sink.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from apkcallchaingenerator.behaviour_analysis import ApiIndicatorMatch, CandidateCallPath
from apkcallchaingenerator.dataflow.evidence import DataFlowEvidence
from apkcallchaingenerator.smali.parser import MethodReference


@dataclass(frozen=True)
class CandidatePathGroup:
    """Equivalent call routes grouped with their source/sink callsite variants."""

    methods: tuple[MethodReference, ...]
    source_caller: MethodReference
    sink_caller: MethodReference
    paths: tuple[CandidateCallPath, ...]
    transformation_matches: tuple[ApiIndicatorMatch, ...]
    supporting_matches: tuple[ApiIndicatorMatch, ...]
    score: int
    score_breakdown: tuple[tuple[str, int], ...]
    rank: int
    dataflow_supported: bool = False
    evidence: tuple[DataFlowEvidence, ...] = ()


def _method_key(method: MethodReference) -> tuple[str, str, str]:
    return (method.class_descriptor, method.name, method.descriptor)


def _match_key(match: ApiIndicatorMatch) -> tuple:
    edge = match.invocation
    return (
        match.role,
        _method_key(match.caller),
        _method_key(edge.target),
        edge.smali_file,
        edge.line_number,
    )


def group_and_rank_candidate_paths(
    paths: Iterable[CandidateCallPath],
    transformations: Iterable[ApiIndicatorMatch] = (),
    supporting_indicators: Iterable[ApiIndicatorMatch] = (),
    data_flow_evidence: Iterable[DataFlowEvidence] = (),
) -> tuple[CandidatePathGroup, ...]:
    """Group equivalent routes and rank them using explainable static signals.

    Group identity is the method route plus source and sink caller methods.
    Different API callsites on the same route remain available in each group.
    Transformations and supporting indicators count only inside route methods.
    Exact source-to-sink evidence receives a separate, explicit ranking bonus.
    """
    grouped: dict[tuple, list[CandidateCallPath]] = {}
    for path in paths:
        key = (path.methods, path.source.caller, path.sink.caller)
        grouped.setdefault(key, []).append(path)

    transformation_matches = tuple(transformations)
    supporting_matches = tuple(supporting_indicators)
    evidence_items = tuple(data_flow_evidence)
    scored = []

    for (methods, source_caller, sink_caller), route_paths in grouped.items():
        # Deduplicate exact source/sink callsite pairs, retaining distinct lines.
        unique_route_paths = {
            (_match_key(path.source), _match_key(path.sink)): path
            for path in route_paths
        }
        route_paths = list(unique_route_paths.values())
        route_methods = set(methods)
        route_transformations = tuple(sorted(
            {_match_key(match): match for match in transformation_matches
             if match.caller in route_methods}.values(),
            key=_match_key,
        ))
        route_supporting = tuple(sorted(
            {_match_key(match): match for match in supporting_matches
             if match.caller in route_methods}.values(),
            key=_match_key,
        ))
        hops = max(0, len(methods) - 1)
        route_evidence = tuple(
            evidence for evidence in evidence_items
            if any(
                evidence.source.location.smali_file == path.source.invocation.smali_file
                and evidence.source.location.line_number == path.source.invocation.line_number
                and evidence.sink.location.smali_file == path.sink.invocation.smali_file
                and evidence.sink.location.line_number == path.sink.invocation.line_number
                for path in route_paths
            )
        )
        breakdown = (
            ("source_and_sink_route", 40),
            ("shorter_route", max(0, 20 - 2 * hops)),
            ("transformation_indicators", min(30, 10 * len(route_transformations))),
            ("supporting_indicators", min(10, 5 * len(route_supporting))),
            ("verified_data_flow_evidence", 60 if route_evidence else 0),
        )
        score = sum(points for _, points in breakdown)
        ordered_paths = tuple(sorted(
            route_paths,
            key=lambda path: (
                path.source.invocation.line_number,
                path.sink.invocation.line_number,
                path.source.invocation.target.class_descriptor,
                path.source.invocation.target.name,
                path.sink.invocation.target.class_descriptor,
                path.sink.invocation.target.name,
            ),
        ))
        method_key = tuple(_method_key(method) for method in methods)
        scored.append((
            score, hops, method_key, source_caller, sink_caller, methods,
            ordered_paths, route_transformations, route_supporting, breakdown,
            bool(route_evidence), route_evidence,
        ))

    scored.sort(key=lambda item: (-item[0], item[1], item[2]))
    return tuple(
        CandidatePathGroup(
            methods=item[5],
            source_caller=item[3],
            sink_caller=item[4],
            paths=item[6],
            transformation_matches=item[7],
            supporting_matches=item[8],
            score=item[0],
            score_breakdown=item[9],
            rank=index,
            dataflow_supported=item[10],
            evidence=item[11],
        )
        for index, item in enumerate(scored, start=1)
    )

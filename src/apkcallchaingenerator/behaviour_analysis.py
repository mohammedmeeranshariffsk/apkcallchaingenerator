""""Correlate primary behaviour indicators before collecting secondary matches.

Candidate paths show call-graph reachability only. Inspect Smali evidence
before deciding whether a behaviour is actually supported.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Iterable

from apkcallchaingenerator.callgraph import CallEdge, CallGraph
from apkcallchaingenerator.catalogue import ApiIndicator, Behaviour, IndicatorGroup
from apkcallchaingenerator.smali.parser import MethodReference


@dataclass(frozen=True)
class ApiIndicatorMatch:
    """A catalogue API indicator matched to an invocation in a caller method."""

    role: str
    indicator: ApiIndicator
    caller: MethodReference
    invocation: CallEdge


@dataclass(frozen=True)
class CandidateCallPath:
    """A source-callsite to sink-callsite path through defined APK methods."""

    source: ApiIndicatorMatch
    sink: ApiIndicatorMatch
    methods: tuple[MethodReference, ...]
    call_edges: tuple[CallEdge, ...]


@dataclass(frozen=True)
class BehaviourGraphAnalysis:
    """Primary and secondary matches for one behaviour."""

    behaviour_key: str
    sources: tuple[ApiIndicatorMatch, ...]
    transformations: tuple[ApiIndicatorMatch, ...]
    sinks: tuple[ApiIndicatorMatch, ...]
    supporting_indicators: tuple[ApiIndicatorMatch, ...]
    candidate_paths: tuple[CandidateCallPath, ...]


def _method_key(method: MethodReference) -> tuple[str, str, str]:
    return method.class_descriptor, method.name, method.descriptor


def find_api_matches(
    graph: CallGraph,
    group: IndicatorGroup,
    role: str,
) -> tuple[ApiIndicatorMatch, ...]:
    """Find exact owner-and-method matches for APIs in one catalogue group."""
    indicators = {
        (api.class_descriptor, method): api
        for api in group.apis
        for method in api.methods
    }
    matches: list[ApiIndicatorMatch] = []

    for edge in graph.edges:
        indicator = indicators.get((edge.target.class_descriptor, edge.target.name))
        if indicator is not None:
            matches.append(
                ApiIndicatorMatch(
                    role=role,
                    indicator=indicator,
                    caller=edge.caller,
                    invocation=edge,
                )
            )

    return tuple(
        sorted(
            matches,
            key=lambda item: (
                _method_key(item.caller),
                item.invocation.smali_file,
                item.invocation.line_number,
                item.invocation.target.class_descriptor,
                item.invocation.target.name,
            ),
        )
    )


def _shortest_paths_from(
    start: MethodReference,
    adjacency: dict[MethodReference, tuple[CallEdge, ...]],
    max_depth: int,
) -> dict[MethodReference, tuple[tuple[MethodReference, ...], tuple[CallEdge, ...]]]:
    """Return one deterministic shortest path from start to each reachable node."""
    found = {start: ((start,), ())}
    queue = deque([(start, 0)])

    while queue:
        current, depth = queue.popleft()
        if depth >= max_depth:
            continue

        methods, edges = found[current]
        for edge in adjacency.get(current, ()):
            target = edge.target
            if target in found:
                continue
            found[target] = (methods + (target,), edges + (edge,))
            queue.append((target, depth + 1))

    return found


def find_candidate_call_paths(
    graph: CallGraph,
    sources: Iterable[ApiIndicatorMatch],
    sinks: Iterable[ApiIndicatorMatch],
    *,
    max_paths: int = 100,
    max_depth: int = 30,
) -> tuple[CandidateCallPath, ...]:
    """Find bounded method-call paths between source and sink API callsites.

    Traversal uses only internal edges. Reachability is a candidate, not
    verified data flow.
    """
    if max_paths < 1:
        raise ValueError("max_paths must be at least 1.")
    if max_depth < 0:
        raise ValueError("max_depth cannot be negative.")

    source_matches = tuple(sources)
    sink_matches = tuple(sinks)
    if not source_matches or not sink_matches:
        return ()

    defined = set(graph.defined_methods)
    adjacency_lists: dict[MethodReference, list[CallEdge]] = {
        method: [] for method in defined
    }
    for edge in graph.edges:
        if edge.caller in defined and edge.target in defined:
            adjacency_lists.setdefault(edge.caller, []).append(edge)

    adjacency = {
        method: tuple(
            sorted(
                edges,
                key=lambda edge: (
                    _method_key(edge.target),
                    edge.smali_file,
                    edge.line_number,
                ),
            )
        )
        for method, edges in adjacency_lists.items()
    }
    sinks_by_caller: dict[MethodReference, list[ApiIndicatorMatch]] = {}
    for sink in sink_matches:
        sinks_by_caller.setdefault(sink.caller, []).append(sink)

    paths: list[CandidateCallPath] = []
    for source in source_matches:
        reachable = _shortest_paths_from(source.caller, adjacency, max_depth)
        reachable_sinks = sorted(
            (caller for caller in sinks_by_caller if caller in reachable),
            key=_method_key,
        )
        for sink_caller in reachable_sinks:
            methods, call_edges = reachable[sink_caller]
            for sink in sinks_by_caller[sink_caller]:
                paths.append(
                    CandidateCallPath(
                        source=source,
                        sink=sink,
                        methods=methods,
                        call_edges=call_edges,
                    )
                )
                if len(paths) >= max_paths:
                    return tuple(paths)

    return tuple(paths)


def analyze_behaviour(
    graph: CallGraph,
    behaviour: Behaviour,
    *,
    max_paths: int = 100,
    max_depth: int = 30,
) -> BehaviourGraphAnalysis:
    """Gate expensive secondary matching on primary source and sink evidence.

    Transformations and supporting APIs are contextual indicators. They are
    deliberately not scanned unless this APK contains at least one primary
    source API and one primary sink API for the selected behaviour.
    """
    sources = find_api_matches(graph, behaviour.sources, "source")
    sinks = find_api_matches(graph, behaviour.sinks, "sink")

    if not sources or not sinks:
        return BehaviourGraphAnalysis(
            behaviour_key=behaviour.key,
            sources=sources,
            transformations=(),
            sinks=sinks,
            supporting_indicators=(),
            candidate_paths=(),
        )

    transformations = find_api_matches(
        graph, behaviour.transformations, "transformation"
    )
    supporting = find_api_matches(
        graph, behaviour.supporting_indicators, "supporting"
    )
    candidate_paths = find_candidate_call_paths(
        graph,
        sources,
        sinks,
        max_paths=max_paths,
        max_depth=max_depth,
    )
    return BehaviourGraphAnalysis(
        behaviour_key=behaviour.key,
        sources=sources,
        transformations=transformations,
        sinks=sinks,
        supporting_indicators=supporting,
        candidate_paths=candidate_paths,
    )

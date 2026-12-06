"""Integrated analysis orchestration for one decoded APK and one behaviour."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from apkcallchaingenerator.behaviour_analysis import BehaviourGraphAnalysis, analyze_behaviour
from apkcallchaingenerator.callgraph import CallGraph, build_call_graph
from apkcallchaingenerator.candidate_ranking import CandidatePathGroup, group_and_rank_candidate_paths
from apkcallchaingenerator.catalogue.loader import Behaviour
from apkcallchaingenerator.dataflow.engine import SourceToSinkResult, analyze_source_to_sink
from apkcallchaingenerator.dataflow.evidence import EvidenceSnippet, extract_relevant_instructions
from apkcallchaingenerator.smali.parser import MethodDefinition


@dataclass(frozen=True)
class BehaviourAnalysisReport:
    behaviour: str
    classification: str
    call_graph: CallGraph
    graph_analysis: BehaviourGraphAnalysis
    data_flow: SourceToSinkResult
    ranked_candidates: tuple[CandidatePathGroup, ...]
    evidence_snippets: tuple[EvidenceSnippet, ...]
    limitations: tuple[str, ...]


def analyze_methods(
    methods: Iterable[MethodDefinition],
    behaviour: Behaviour,
    *,
    max_paths: int = 100,
    max_depth: int = 30,
    max_dataflow_iterations: int = 50,
    evidence_context: int = 2,
) -> BehaviourAnalysisReport:
    """Run candidate discovery, source-to-sink taint, ranking, and extraction.

    The call graph is retained as candidate context; only taint reaching a
    configured sink argument creates a data-flow-supported flow.
    """
    method_list = tuple(methods)
    graph = build_call_graph(method_list)
    graph_result = analyze_behaviour(
        graph, behaviour, max_paths=max_paths, max_depth=max_depth
    )
    data_flow = analyze_source_to_sink(
        method_list, behaviour, max_iterations=max_dataflow_iterations
    )
    ranked = group_and_rank_candidate_paths(
        graph_result.candidate_paths,
        graph_result.transformations,
        graph_result.supporting_indicators,
        data_flow_evidence=tuple(flow.evidence for flow in data_flow.flows),
    )
    snippets = tuple(
        snippet
        for flow in data_flow.flows
        for snippet in extract_relevant_instructions(
            method_list, flow.evidence, context_instructions=evidence_context
        )
    )
    if data_flow.flows:
        classification = "data_flow_supported"
    elif data_flow.unresolved_calls or data_flow.iterations >= max_dataflow_iterations:
        classification = "inconclusive"
    else:
        classification = "not_demonstrated"

    limitations = tuple(dict.fromkeys(
        data_flow.limitations
        + (
            "Call-graph reachability alone is not treated as data-flow proof.",
            "A not_demonstrated result means this analysis did not establish a flow; it is not proof of absence.",
        )
    ))
    return BehaviourAnalysisReport(
        behaviour=behaviour.key,
        classification=classification,
        call_graph=graph,
        graph_analysis=graph_result,
        data_flow=data_flow,
        ranked_candidates=ranked,
        evidence_snippets=snippets,
        limitations=limitations,
    )

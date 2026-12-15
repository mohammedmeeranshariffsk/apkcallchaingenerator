"""End-to-end APK candidate discovery, LLM evaluation, and reporting."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable

from apkcallchaingenerator.behaviour_analysis import analyze_behaviour
from apkcallchaingenerator.caller_context import build_caller_context_report
from apkcallchaingenerator.callgraph import build_call_graph
from apkcallchaingenerator.candidate_ranking import group_and_rank_candidate_paths
from apkcallchaingenerator.catalogue import load_catalogue
from apkcallchaingenerator.configuration import load_tool_paths
from apkcallchaingenerator.decompilation import decompile_apk_with_result
from apkcallchaingenerator.evaluation import (
    CandidateEvaluationError,
    GeminiCandidateEvaluator,
    LocalCandidateEvaluator,
    _evidence_prompt,
)
from apkcallchaingenerator.evidence import build_candidate_evidence
from apkcallchaingenerator.reporting import build_analysis_report, write_analysis_report
from apkcallchaingenerator.observability import configure_phoenix_tracing
from apkcallchaingenerator.smali import extract_smali_tree
from apkcallchaingenerator.static_indicators import scan_static_indicators
from apkcallchaingenerator.token_budget import measure_prompt_tokens


def _tracer():
    try:
        from opentelemetry import trace
        return trace.get_tracer("apkcallchaingenerator.pipeline")
    except ImportError:
        return None


def _mark_span_ok(span) -> None:
    """Mark a completed pipeline stage as successful in Phoenix."""
    try:
        from opentelemetry.trace import Status, StatusCode
    except ImportError:
        return
    span.set_status(Status(StatusCode.OK))


def run_analysis(
    apk_path: str | Path,
    *,
    behaviour_key: str = "sms_exfiltration",
    output_path: str | Path | None = None,
    apktool_output: str | Path | None = None,
    model: str = "gemini-3.5-flash-lite",
    max_candidates: int = 30,
    max_depth: int = 30,
    token_budget: int = 12000,
    max_retries: int = 2,
    evaluator: Any | None = None,
    progress_callback: Callable[[str], None] | None = None,
    local_base_url: str | None = None,
    local_model: str | None = None,
    local_timeout_seconds: float = 1500.0,
    local_max_tool_calls: int = 4,
    hypothesis: str = "",
    caller_context_depth: int = 5,
    fallback_model: str | None = None,
) -> tuple[dict, Path]:
    def progress(message: str) -> None:
        if progress_callback is not None:
            progress_callback(message)

    if caller_context_depth < 0:
        raise ValueError("caller_context_depth cannot be negative.")
    if local_model is not None:
        model = local_model
        if local_max_tool_calls < 0 or local_max_tool_calls > 4:
            raise ValueError("local_max_tool_calls must be between 0 and 4.")
        if local_timeout_seconds <= 0:
            raise ValueError("local_timeout_seconds must be greater than zero.")
    progress("Validating APK path and analysis limits.")
    apk = Path(apk_path).expanduser().resolve()
    if not apk.is_file():
        raise FileNotFoundError(f"APK not found: {apk}")
    if max_candidates < 1 or token_budget < 1 or max_retries < 0:
        raise ValueError("Candidate/token limits must be positive and retries cannot be negative.")

    # Configure the process-global provider before obtaining pipeline tracers.
    progress("Configuring Phoenix tracing.")
    configure_phoenix_tracing()
    tracer = _tracer()
    def span(name):
        return tracer.start_as_current_span(name) if tracer else _NullSpan()

    with span("apk_analysis.run") as run_span:
        run_span.set_attribute("apk.filename", apk.name)
        run_span.set_attribute("apk.size_bytes", apk.stat().st_size)
        run_span.set_attribute("analysis.behaviour", behaviour_key)
        run_span.set_attribute("analysis.model", model)
        run_span.set_attribute("analysis.max_candidates", max_candidates)
        run_span.set_attribute("analysis.max_depth", max_depth)
        run_span.set_attribute("analysis.token_budget", token_budget)
        run_span.set_attribute("analysis.max_retries", max_retries)

        with span("apk_analysis.decompile.apktool") as decompile_span:
            tool_paths = load_tool_paths()
            decompilation = decompile_apk_with_result(
                apk, tool_paths, apktool_output, progress_callback=progress
            )
            smali_root = decompilation.output_dir
            decompile_span.set_attribute("decompilation.output_directory", str(smali_root))
            decompile_span.set_attribute(
                "decompilation.resource_decoding", decompilation.resource_decoding
            )
            decompile_span.set_attribute(
                "decompilation.fallback_used", decompilation.fallback_used
            )
            if decompilation.primary_error:
                decompile_span.set_attribute(
                    "decompilation.primary_error", decompilation.primary_error
                )
            run_span.set_attribute(
                "analysis.decompilation_resource_fallback", decompilation.fallback_used
            )
            _mark_span_ok(decompile_span)
        progress("Extracting Smali methods from decoded DEX files.")
        with span("apk_analysis.extract_smali") as extract_span:
            methods = extract_smali_tree(smali_root)
            progress(f"Smali extraction complete: {len(methods)} methods found.")
            progress("Building the inter-method call graph.")
            graph = build_call_graph(methods)
            progress(f"Call graph built: {len(graph.defined_methods)} methods and {len(graph.edges)} edges.")
            extract_span.set_attribute("smali.method_count", len(methods))
            extract_span.set_attribute("call_graph.method_count", len(graph.defined_methods))
            extract_span.set_attribute("call_graph.edge_count", len(graph.edges))
            _mark_span_ok(extract_span)
        progress("Loading the behaviour catalogue.")
        catalogue = load_catalogue()
        if behaviour_key not in catalogue.behaviours:
            raise ValueError(
                f"Unknown behaviour '{behaviour_key}'. Available: {', '.join(catalogue.behaviours)}"
            )
        behaviour = catalogue.behaviours[behaviour_key]
        progress(f"Scanning static indicators for behaviour: {behaviour_key}.")
        with span("apk_analysis.scan_static_indicators") as indicator_span:
            static_indicators = scan_static_indicators(smali_root, behaviour)
            progress(f"Static indicator scan complete: {len(static_indicators)} matches.")
            indicator_span.set_attribute("indicators.total_match_count", len(static_indicators))
            for role in ("source", "transformation", "sink", "supporting"):
                role_matches = [item for item in static_indicators if item.role == role]
                indicator_span.set_attribute(f"indicators.{role}_match_count", len(role_matches))
                indicator_span.set_attribute(
                    f"indicators.{role}_matches",
                    [f"{item.kind}:{item.value}@{item.file}:{item.line_number}" for item in role_matches],
                )
            _mark_span_ok(indicator_span)
        progress(f"Building caller-context subgraphs for all catalogue API indicators (depth={caller_context_depth}).")
        caller_context_report = build_caller_context_report(
            graph, behaviour, caller_depth=caller_context_depth,
            static_indicators=static_indicators,
        )
        progress(
            f"Caller-context reconstruction complete: {caller_context_report['indicator_callsite_count']} API callsites, "
            f"{caller_context_report['merged_component_count']} merged components."
        )
        progress("Matching behaviour sources, transformations, sinks, and supporting APIs.")
        with span("apk_analysis.discover_candidates") as discovery_span:
            path_limit = max_candidates * 20
            analysis = analyze_behaviour(graph, behaviour, max_paths=path_limit, max_depth=max_depth)
            progress(
                f"Indicator matching complete: {len(analysis.sources)} sources, "
                f"{len(analysis.transformations)} transformations, {len(analysis.sinks)} sinks, "
                f"{len(analysis.supporting_indicators)} supporting matches; "
                f"{len(analysis.candidate_paths)} connected paths."
            )
            progress("Grouping and ranking discovered call paths.")
            ranked_groups = group_and_rank_candidate_paths(
                analysis.candidate_paths, analysis.transformations, analysis.supporting_indicators
            )
            groups = ranked_groups[:max_candidates]
            progress(f"Candidate ranking complete: {len(ranked_groups)} groups; selected {len(groups)}.")
            if not groups:
                progress("No candidates were discovered. Writing an empty-candidate report; stage counts are available in Phoenix.")
            discovery_span.set_attribute("discovery.source_match_count", len(analysis.sources))
            discovery_span.set_attribute("discovery.transformation_match_count", len(analysis.transformations))
            discovery_span.set_attribute("discovery.sink_match_count", len(analysis.sinks))
            discovery_span.set_attribute("discovery.supporting_match_count", len(analysis.supporting_indicators))
            discovery_span.set_attribute("discovery.static_indicator_match_count", len(static_indicators))
            def describe_api(item):
                target = item.invocation.target
                return f"{target.class_descriptor}->{target.name}{target.descriptor}"

            def unique_apis(matches):
                # Keep first-seen order while reporting each API descriptor once.
                return list(dict.fromkeys(describe_api(item) for item in matches))

            def describe_match(item):
                target = item.invocation.target
                caller = item.caller
                return (
                    f"role={item.role};caller={caller.class_descriptor}->{caller.name}{caller.descriptor};"
                    f"api={describe_api(item)};"
                    f"location={item.invocation.smali_file}:{item.invocation.line_number}"
                )

            source_apis = unique_apis(analysis.sources)
            sink_apis = unique_apis(analysis.sinks)
            transformation_apis = unique_apis(analysis.transformations)
            supporting_apis = unique_apis(analysis.supporting_indicators)
            discovery_span.set_attribute("discovery.source_apis", source_apis)
            discovery_span.set_attribute("discovery.sink_apis", sink_apis)
            discovery_span.set_attribute("discovery.transformation_apis", transformation_apis)
            discovery_span.set_attribute("discovery.supporting_apis", supporting_apis)
            discovery_span.set_attribute("discovery.source_api_count", len(source_apis))
            discovery_span.set_attribute("discovery.sink_api_count", len(sink_apis))
            discovery_span.set_attribute("discovery.transformation_api_count", len(transformation_apis))
            discovery_span.set_attribute("discovery.supporting_api_count", len(supporting_apis))
            discovery_span.set_attribute("discovery.source_callsite_count", len(analysis.sources))
            discovery_span.set_attribute("discovery.sink_callsite_count", len(analysis.sinks))
            discovery_span.set_attribute("discovery.transformation_callsite_count", len(analysis.transformations))
            discovery_span.set_attribute("discovery.supporting_callsite_count", len(analysis.supporting_indicators))
            discovery_span.set_attribute("discovery.source_callsites", [describe_match(item) for item in analysis.sources])
            discovery_span.set_attribute("discovery.sink_callsites", [describe_match(item) for item in analysis.sinks])
            discovery_span.set_attribute("discovery.transformation_callsites", [describe_match(item) for item in analysis.transformations])
            discovery_span.set_attribute("discovery.supporting_callsites", [describe_match(item) for item in analysis.supporting_indicators])
            discovery_span.set_attribute("discovery.candidate_path_count", len(analysis.candidate_paths))
            discovery_span.set_attribute("discovery.path_limit", path_limit)
            discovery_span.set_attribute("discovery.path_limit_reached", len(analysis.candidate_paths) >= path_limit)
            discovery_span.set_attribute("discovery.path_limit_utilization", len(analysis.candidate_paths) / path_limit)
            discovery_span.set_attribute("discovery.ranked_group_count", len(ranked_groups))
            discovery_span.set_attribute(
                "discovery.grouped_path_variant_count",
                sum(len(item.paths) for item in ranked_groups),
            )
            discovery_span.set_attribute(
                "discovery.largest_group_path_variant_count",
                max((len(item.paths) for item in ranked_groups), default=0),
            )
            discovery_span.set_attribute(
                "discovery.ranked_candidates",
                [
                    f"rank={item.rank};score={item.score};path_variants={len(item.paths)};methods="
                    + " -> ".join(
                        f"{method.class_descriptor}->{method.name}{method.descriptor}"
                        for method in item.methods
                    )
                    for item in ranked_groups
                ],
            )
            discovery_span.set_attribute(
                "discovery.candidate_paths",
                [
                    f"source={path.source.invocation.target.class_descriptor}->{path.source.invocation.target.name}{path.source.invocation.target.descriptor}"
                    f"@{path.source.invocation.smali_file}:{path.source.invocation.line_number};"
                    + " -> ".join(
                        f"{method.class_descriptor}->{method.name}{method.descriptor}"
                        for method in path.methods
                    )
                    + f";sink={path.sink.invocation.target.class_descriptor}->{path.sink.invocation.target.name}{path.sink.invocation.target.descriptor}"
                    f"@{path.sink.invocation.smali_file}:{path.sink.invocation.line_number}"
                    for path in analysis.candidate_paths
                ],
            )
            discovery_span.set_attribute("discovery.selected_candidate_count", len(groups))
            discovery_span.set_attribute("discovery.candidate_limit_applied", len(ranked_groups) > max_candidates)
            _mark_span_ok(discovery_span)

        run_span.set_attribute("analysis.selected_candidate_count", len(groups))
        if evaluator is None and groups:
            progress(f"Initializing LLM evaluator ({model}).")
            if local_model is not None:
                from apkcallchaingenerator.investigation import (
                    LocalLlamaCppClient, StaticInvestigationTools,
                )
                local_client = LocalLlamaCppClient(
                    base_url=local_base_url or "http://127.0.0.1:8080/v1",
                    model=local_model,
                    timeout=local_timeout_seconds,
                )
                static_tools = StaticInvestigationTools(smali_root, methods, graph)
                evaluator = LocalCandidateEvaluator(
                    local_client, static_tools,
                    max_tool_calls=local_max_tool_calls,
                    hypothesis=hypothesis,
                )
            else:
                evaluator = GeminiCandidateEvaluator(model=model, fallback_model=fallback_model)

        results = []
        evaluated_count = 0
        budget_skipped_count = 0
        evaluation_failed_count = 0
        for candidate in groups:
            progress(f"Candidate {candidate.rank}: preparing evidence ({len(candidate.methods)} methods, {len(candidate.paths)} path variants).")
            with span("apk_analysis.candidate") as candidate_span:
                candidate_key = "|".join(
                    f"{method.class_descriptor}->{method.name}{method.descriptor}"
                    for method in candidate.methods
                )
                candidate_id = hashlib.sha256(candidate_key.encode("utf-8")).hexdigest()[:16]
                candidate_span.set_attribute("candidate.id", candidate_id)
                candidate_span.set_attribute("candidate.rank", candidate.rank)
                candidate_span.set_attribute("candidate.heuristic_score", candidate.score)
                candidate_span.set_attribute("candidate.method_count", len(candidate.methods))
                candidate_span.set_attribute("candidate.path_variant_count", len(candidate.paths))
                with span("apk_analysis.candidate.prepare_evidence") as preparation_span:
                    preparation_span.set_attribute("candidate.id", candidate_id)
                    preparation_span.set_attribute("candidate.rank", candidate.rank)
                    preparation_span.set_attribute("candidate.heuristic_score", candidate.score)
                    preparation_span.set_attribute("candidate.method_count", len(candidate.methods))
                    preparation_span.set_attribute("candidate.path_variant_count", len(candidate.paths))
                    evidence = build_candidate_evidence(
                        smali_root, methods, candidate, behaviour_key=behaviour_key,
                        static_indicators=static_indicators,
                    )
                    prompt, _ = _evidence_prompt(evidence)
                    progress(f"Candidate {candidate.rank}: evidence prepared ({len(evidence.methods)} methods, {len(evidence.api_calls)} API calls, {len(prompt)} prompt characters).")
                    preparation_span.set_attribute("evidence.method_count", len(evidence.methods))
                    preparation_span.set_attribute(
                        "evidence.methods",
                        [f"{item.method.class_descriptor}->{item.method.name}{item.method.descriptor}" for item in evidence.methods],
                    )
                    preparation_span.set_attribute("evidence.api_call_count", len(evidence.api_calls))
                    preparation_span.set_attribute("evidence.static_indicator_count", len(evidence.static_indicators))
                    preparation_span.set_attribute(
                        "evidence.api_calls",
                        [f"{item.role}:{item.caller.class_descriptor}->{item.caller.name}{item.caller.descriptor} => {item.target.class_descriptor}->{item.target.name}{item.target.descriptor} @ {item.smali_file}:{item.line_number}" for item in evidence.api_calls],
                    )
                    preparation_span.set_attribute("evidence.route_call_count", len(evidence.route_calls))
                    preparation_span.set_attribute(
                        "evidence.route_calls",
                        [f"{item.caller.class_descriptor}->{item.caller.name}{item.caller.descriptor} => {item.callee.class_descriptor}->{item.callee.name}{item.callee.descriptor} @ {item.smali_file}:{item.line_number}" for item in evidence.route_calls],
                    )
                    preparation_span.set_attribute("evidence.character_count", evidence.total_characters)
                    preparation_span.set_attribute("evidence.truncated", evidence.truncated)
                    preparation_span.set_attribute(
                        "evidence.truncated_method_count",
                        sum(1 for item in evidence.methods if item.truncated),
                    )
                    preparation_span.set_attribute("prompt.character_count", len(prompt))
                    _mark_span_ok(preparation_span)
                progress(f"Candidate {candidate.rank}: measuring prompt token usage.")
                with span("apk_analysis.candidate.measure_tokens") as token_span:
                    measurement = measure_prompt_tokens(
                        prompt, budget=token_budget,
                        client=getattr(evaluator, "_client", None), model=model
                    )
                    token_span.set_attribute("candidate.id", candidate_id)
                    token_span.set_attribute("candidate.rank", candidate.rank)
                    token_span.set_attribute("tokens.input", measurement.input_tokens)
                    token_span.set_attribute("tokens.budget", measurement.budget)
                    token_span.set_attribute("tokens.within_budget", measurement.within_budget)
                    token_span.set_attribute("tokens.measurement_method", measurement.method)
                    _mark_span_ok(token_span)
                budget_status = "within budget" if measurement.within_budget else "over budget"
                progress(f"Candidate {candidate.rank}: token measurement complete ({measurement.input_tokens} tokens; budget {token_budget}; {budget_status}).")
                call_chain = [
                    f"{method.class_descriptor}->{method.name}{method.descriptor}"
                    for method in candidate.methods
                ]
                # The route methods end at the APK method that invokes the sink.
                # Include the matched external sink API call(s) as the final hop(s)
                # so the reviewer can see the actual operation, not just its wrapper.
                sink_calls = dict.fromkeys(
                    (
                        f"{path.sink.invocation.target.class_descriptor}->"
                        f"{path.sink.invocation.target.name}"
                        f"{path.sink.invocation.target.descriptor}"
                    )
                    for path in candidate.paths
                )
                call_chain.extend(sink_calls)
                call_edges = []
                seen_call_edges = set()
                for path in candidate.paths:
                    for edge in path.call_edges:
                        key = (
                            edge.caller,
                            edge.target,
                            edge.smali_file,
                            edge.line_number,
                            edge.edge_kind,
                        )
                        if key in seen_call_edges:
                            continue
                        seen_call_edges.add(key)
                        call_edges.append({
                            "kind": edge.edge_kind,
                            "caller": (
                                f"{edge.caller.class_descriptor}->{edge.caller.name}"
                                f"{edge.caller.descriptor}"
                            ),
                            "callee": (
                                f"{edge.target.class_descriptor}->{edge.target.name}"
                                f"{edge.target.descriptor}"
                            ),
                            "file": edge.smali_file,
                            "line": edge.line_number,
                        })
                if not measurement.within_budget:
                    budget_skipped_count += 1
                    run_span.set_attribute("analysis.budget_skipped_count", budget_skipped_count)
                    results.append({
                        "call_chain": call_chain,
                        "call_edges": call_edges,
                        "summary": "Not evaluated because the candidate exceeded the configured token budget.",
                        "assessment": "not_evaluated",
                    })
                    candidate_span.set_attribute("candidate.outcome", "budget_skipped")
                    _mark_span_ok(candidate_span)
                    continue

                last_error = None
                for attempt in range(max_retries + 1):
                    try:
                        progress(f"Candidate {candidate.rank}: sending evidence to {model} (attempt {attempt + 1}/{max_retries + 1}).")
                        with span(f"apk_analysis.llm.evaluate_candidate.attempt_{attempt + 1}") as evaluation_span:
                            evaluation_span.set_attribute("candidate.id", candidate_id)
                            evaluation_span.set_attribute("candidate.rank", candidate.rank)
                            evaluation_span.set_attribute("candidate.heuristic_score", candidate.score)
                            evaluation_span.set_attribute("candidate.input_tokens", measurement.input_tokens)
                            evaluation_span.set_attribute("candidate.retry_index", attempt)
                            evaluation_span.set_attribute("candidate.retry_limit", max_retries)
                            result = evaluator.evaluate(evidence)
                            evaluation_span.set_attribute("candidate.assessment", result.assessment)
                            if getattr(result, "classification", ""):
                                evaluation_span.set_attribute("candidate.classification", result.classification)
                                evaluation_span.set_attribute("candidate.maliciousness_score", result.maliciousness_score)
                            else:
                                evaluation_span.set_attribute("candidate.confidence", result.confidence)
                            evaluation_span.set_attribute("candidate.model", result.model)
                            evaluation_span.set_attribute("candidate.evidence_reference_count", len(result.evidence_references))
                            evaluation_span.set_attribute("candidate.missing_evidence_count", len(result.missing_evidence))
                            evaluation_span.set_attribute("candidate.limitation_count", len(result.limitations))
                            _mark_span_ok(evaluation_span)
                        progress(f"Candidate {candidate.rank}: LLM assessment = {result.assessment}.")
                        evaluated_count += 1
                        results.append({
                            "call_chain": call_chain,
                            "call_edges": call_edges,
                            "summary": result.summary,
                            "assessment": result.assessment,
                            "classification": getattr(result, "classification", ""),
                            "maliciousness_score": getattr(result, "maliciousness_score", 0),
                            "investigation_evidence": list(getattr(result, "investigation_evidence", ())),
                            "reasoning": result.reasoning,
                            "evidence_references": list(result.evidence_references),
                            "missing_evidence": list(result.missing_evidence),
                            "limitations": list(result.limitations),
                        })
                        last_error = None
                        break
                    except CandidateEvaluationError as exc:
                        last_error = str(exc)
                        progress(f"Candidate {candidate.rank}: evaluation attempt {attempt + 1} failed: {last_error}")
                        if attempt >= max_retries:
                            evaluation_failed_count += 1
                            run_span.set_attribute("analysis.evaluation_failed_count", evaluation_failed_count)
                            results.append({
                                "call_chain": call_chain,
                                "call_edges": call_edges,
                                "summary": "Not evaluated because the LLM evaluation failed.",
                                "assessment": "not_evaluated",
                            })

                candidate_span.set_attribute(
                    "candidate.outcome",
                    "evaluation_failed" if last_error is not None else "evaluated",
                )
                _mark_span_ok(candidate_span)

        progress("Building the final analysis report.")
        def report_match(item):
            target = item.invocation.target
            return {
                "api": f"{target.class_descriptor}->{target.name}{target.descriptor}",
                "caller": f"{item.caller.class_descriptor}->{item.caller.name}{item.caller.descriptor}",
                "file": item.invocation.smali_file,
                "line": item.invocation.line_number,
            }

        if analysis.candidate_paths:
            discovery_status = "paths_found"
            discovery_reason = None
        elif not analysis.sources:
            discovery_status = "no_source_callsites"
            discovery_reason = "No configured source API callsites matched in the decoded call graph."
        elif not analysis.sinks:
            discovery_status = "no_sink_callsites"
            discovery_reason = "No configured sink API callsites matched in the decoded call graph."
        else:
            discovery_status = "no_connected_paths"
            discovery_reason = (
                "Source and sink API callsites were found, but no directed method-call path "
                f"connected their caller methods within max_depth={max_depth}."
            )

        discovery_diagnostics = {
            "status": discovery_status,
            "reason": discovery_reason,
            "counts": {
                "methods_extracted": len(methods),
                "call_graph_methods": len(graph.defined_methods),
                "call_graph_edges": len(graph.edges),
                "inferred_callback_edges": sum(
                    edge.edge_kind == "callback" for edge in graph.edges
                ),
                "static_indicator_matches": len(static_indicators),
                "source_callsites": len(analysis.sources),
                "transformation_callsites": len(analysis.transformations),
                "sink_callsites": len(analysis.sinks),
                "supporting_callsites": len(analysis.supporting_indicators),
                "connected_paths": len(analysis.candidate_paths),
                "ranked_groups": len(ranked_groups),
                "selected_candidates": len(groups),
            },
            "matched_callsites": {
                "sources": [report_match(item) for item in analysis.sources],
                "transformations": [report_match(item) for item in analysis.transformations],
                "sinks": [report_match(item) for item in analysis.sinks],
                "supporting": [report_match(item) for item in analysis.supporting_indicators],
            },
            "analysis_scope": (
                "Method-level call-graph reachability only; this does not prove register-level "
                "data flow, runtime execution, or malicious intent. Runnable callback edges "
                "are statically inferred from Smali patterns and do not prove execution."
            ),
        }
        report = build_analysis_report(
            behaviour_title=behaviour.title,
            candidates=results,
            discovery=discovery_diagnostics,
        )
        report["decompilation"] = {
            "output_directory": str(smali_root),
            "resource_decoding": decompilation.resource_decoding,
            "archive_preparation": decompilation.archive_preparation,
        }
        run_span.set_attribute("analysis.evaluated_count", evaluated_count)
        run_span.set_attribute("analysis.budget_skipped_count", budget_skipped_count)
        run_span.set_attribute("analysis.evaluation_failed_count", evaluation_failed_count)
        run_span.set_attribute("analysis.report_candidate_count", len(results))
        run_span.set_attribute("analysis.report_supported_count", sum(1 for item in results if item["assessment"] == "supported"))
        run_span.set_attribute("analysis.report_inconclusive_count", sum(1 for item in results if item["assessment"] == "inconclusive"))
        run_span.set_attribute("analysis.report_not_supported_count", sum(1 for item in results if item["assessment"] == "not_supported"))
        run_span.set_attribute("analysis.report_not_evaluated_count", sum(1 for item in results if item["assessment"] == "not_evaluated"))
        _mark_span_ok(run_span)
        destination = Path(output_path) if output_path else Path("build") / "reports" / f"{apk.stem}.analysis.json"
        written_report = write_analysis_report(report, destination)
        caller_context_destination = written_report.with_name(
            f"{written_report.stem}.callchain-reconstruction.json"
        )
        caller_context_destination.parent.mkdir(parents=True, exist_ok=True)
        caller_context_destination.write_text(
            json.dumps(caller_context_report, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        progress(f"Caller-context troubleshooting report written to {caller_context_destination}.")
        progress(f"Analysis complete. Report written to {written_report}.")
        return report, written_report


class _NullSpan:
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False
    def set_attribute(self, *_):
        return None

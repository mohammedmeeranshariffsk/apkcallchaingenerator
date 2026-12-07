"""End-to-end APK candidate discovery, LLM evaluation, and reporting."""

from __future__ import annotations

import hashlib
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from apkcallchaingenerator.behaviour_analysis import analyze_behaviour
from apkcallchaingenerator.callgraph import build_call_graph
from apkcallchaingenerator.candidate_ranking import group_and_rank_candidate_paths
from apkcallchaingenerator.catalogue import load_catalogue
from apkcallchaingenerator.configuration import load_tool_paths
from apkcallchaingenerator.decompilation import decompile_apk
from apkcallchaingenerator.evaluation import (
    CandidateEvaluationError,
    GeminiCandidateEvaluator,
    _evidence_prompt,
    evaluation_to_dict,
)
from apkcallchaingenerator.evidence import build_candidate_evidence
from apkcallchaingenerator.evidence_index import build_evidence_index
from apkcallchaingenerator.reporting import build_analysis_report, write_analysis_report
from apkcallchaingenerator.observability import configure_phoenix_tracing
from apkcallchaingenerator.smali import extract_smali_tree
from apkcallchaingenerator.token_budget import measure_prompt_tokens


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tracer():
    try:
        from opentelemetry import trace
        return trace.get_tracer("apkcallchaingenerator.pipeline")
    except ImportError:
        return None


def run_analysis(
    apk_path: str | Path,
    *,
    behaviour_key: str = "sms_exfiltration",
    output_path: str | Path | None = None,
    apktool_output: str | Path | None = None,
    model: str = "gemini-2.5-flash",
    max_candidates: int = 30,
    max_depth: int = 30,
    token_budget: int = 12000,
    max_retries: int = 2,
    evaluator: Any | None = None,
) -> tuple[dict, Path]:
    apk = Path(apk_path).expanduser().resolve()
    if not apk.is_file():
        raise FileNotFoundError(f"APK not found: {apk}")
    if max_candidates < 1 or token_budget < 1 or max_retries < 0:
        raise ValueError("Candidate/token limits must be positive and retries cannot be negative.")

    # Configure the process-global provider before obtaining pipeline tracers.
    configure_phoenix_tracing()
    tracer = _tracer()
    def span(name):
        return tracer.start_as_current_span(name) if tracer else _NullSpan()

    with span("apk_analysis.run"):
        with span("apk_analysis.decompile.apktool"):
            tool_paths = load_tool_paths()
            smali_root = decompile_apk(apk, tool_paths, apktool_output)
        with span("apk_analysis.extract_smali"):
            methods = extract_smali_tree(smali_root)
            graph = build_call_graph(methods)
        catalogue = load_catalogue()
        if behaviour_key not in catalogue.behaviours:
            raise ValueError(
                f"Unknown behaviour '{behaviour_key}'. Available: {', '.join(catalogue.behaviours)}"
            )
        behaviour = catalogue.behaviours[behaviour_key]
        with span("apk_analysis.discover_candidates"):
            analysis = analyze_behaviour(graph, behaviour, max_paths=max_candidates * 20, max_depth=max_depth)
            groups = group_and_rank_candidate_paths(
                analysis.candidate_paths, analysis.transformations, analysis.supporting_indicators
            )[:max_candidates]

        if evaluator is None and groups:
            evaluator = GeminiCandidateEvaluator(model=model)

        results, failures = [], []
        for candidate in groups:
            candidate_started = time.perf_counter()
            with span("apk_analysis.candidate.prepare_evidence"):
                evidence = build_candidate_evidence(
                    smali_root, methods, candidate, behaviour_key=behaviour_key
                )
                prompt, _ = _evidence_prompt(evidence)
            measurement = measure_prompt_tokens(prompt, budget=token_budget, client=getattr(evaluator, "_client", None), model=model)
            base = {
                "rank": candidate.rank,
                "heuristic_score": candidate.score,
                "methods": [f"{m.class_descriptor}->{m.name}{m.descriptor}" for m in candidate.methods],
                "token_measurement": asdict(measurement),
                "smali_methods_available": len(evidence.methods),
                "evidence_index": build_evidence_index(evidence),
            }
            if not measurement.within_budget:
                results.append({**base, "status": "budget_exceeded", "assessment": None})
                continue

            last_error = None
            for attempt in range(max_retries + 1):
                try:
                    with span(f"apk_analysis.llm.evaluate_candidate.attempt_{attempt + 1}") as evaluation_span:
                        result = evaluator.evaluate(evidence)
                        evaluation_span.set_attribute("candidate.rank", candidate.rank)
                        evaluation_span.set_attribute("candidate.input_tokens", measurement.input_tokens)
                        evaluation_span.set_attribute("candidate.assessment", result.assessment)
                        evaluation_span.set_attribute("candidate.confidence", result.confidence)
                    results.append({
                        **base,
                        **evaluation_to_dict(result),
                        "attempts": attempt + 1,
                        "latency_seconds": round(time.perf_counter() - candidate_started, 3),
                    })
                    last_error = None
                    break
                except CandidateEvaluationError as exc:
                    last_error = str(exc)
                    if attempt >= max_retries:
                        failures.append({**base, "error": last_error, "attempts": attempt + 1})
                        results.append({**base, "status": "failed", "assessment": None})
            if last_error and not any(r.get("rank") == candidate.rank for r in results):
                results.append({**base, "status": "failed", "assessment": None})

        report = build_analysis_report(
            apk_path=apk,
            behaviour_key=behaviour_key,
            decompilation={
                "apktool_output": str(smali_root),
                "sha256": _sha256(apk),
                "method_count": len(methods),
                "call_edge_count": len(graph.edges),
            },
            discovery={
                "source_matches": len(analysis.sources),
                "transformation_matches": len(analysis.transformations),
                "sink_matches": len(analysis.sinks),
                "supporting_matches": len(analysis.supporting_indicators),
                "raw_candidate_paths": len(analysis.candidate_paths),
                "candidate_count": len(groups),
            },
            evaluations=results,
            failures=failures,
            configuration={
                "model": model,
                "max_candidates": max_candidates,
                "max_depth": max_depth,
                "token_budget": token_budget,
                "max_retries": max_retries,
            },
        )
        destination = Path(output_path) if output_path else Path("build") / "reports" / f"{apk.stem}.analysis.json"
        return report, write_analysis_report(report, destination)


class _NullSpan:
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False
    def set_attribute(self, *_):
        return None

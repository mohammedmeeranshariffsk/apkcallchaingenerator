"""End-to-end APK candidate discovery, LLM evaluation, and reporting."""

from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from apkcallchaingenerator.behaviour_analysis import analyze_behaviour
from apkcallchaingenerator.callgraph import build_call_graph
from apkcallchaingenerator.candidate_ranking import group_and_rank_candidate_paths
from apkcallchaingenerator.catalogue import load_catalogue
from apkcallchaingenerator.configuration import load_tool_paths
from apkcallchaingenerator.decompilation import decompile_apk
from apkcallchaingenerator.decompilation.jadx import decompile_java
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


def _java_source_for_method(java_root: Path, class_descriptor: str) -> tuple[str | None, str | None]:
    relative = class_descriptor.strip("L;").replace("/", "/")
    candidate = java_root / (relative + ".java")
    if not candidate.is_file():
        # Inner/anonymous classes are often emitted in the outer class file.
        parts = relative.split("$")
        for end in range(len(parts) - 1, 0, -1):
            candidate = java_root / (("$".join(parts[:end])) + ".java")
            if candidate.is_file():
                break
    if not candidate.is_file():
        return None, None
    try:
        text = candidate.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None
    return candidate.relative_to(java_root).as_posix(), text


def _extract_java_method(source: str, method_name: str) -> str | None:
    """Best-effort extraction of a decompiled Java method declaration/body."""
    needle = method_name + "("
    cursor = 0
    while True:
        position = source.find(needle, cursor)
        if position < 0:
            return None
        cursor = position + len(needle)
        depth = 1
        index = cursor
        while index < len(source) and depth:
            if source[index] == "(":
                depth += 1
            elif source[index] == ")":
                depth -= 1
            index += 1
        if depth:
            continue
        close_paren = index - 1
        brace = source.find("{", close_paren)
        semicolon = source.find(";", close_paren)
        if brace < 0 or (semicolon >= 0 and semicolon < brace) or brace - close_paren > 240:
            continue
        # Reject ordinary call sites: declarations have a type/modifier prefix
        # on the same line and no statement terminator before the body.
        line_start = source.rfind("\n", 0, position) + 1
        prefix = source[line_start:position].strip()
        if not prefix or "=" in prefix or prefix.endswith(("return", "new")):
            continue
        body_depth = 0
        for finish in range(brace, len(source)):
            if source[finish] == "{":
                body_depth += 1
            elif source[finish] == "}":
                body_depth -= 1
                if body_depth == 0:
                    return source[line_start:finish + 1]
    return None


def _extract_java_method(source: str, method_name: str) -> str | None:
    """Best-effort extraction of a JADX-reconstructed Java method body."""
    needle = method_name + "("
    cursor = 0
    while True:
        position = source.find(needle, cursor)
        if position < 0:
            return None
        cursor = position + len(needle)
        depth = 1
        index = cursor
        while index < len(source) and depth:
            if source[index] == "(": depth += 1
            elif source[index] == ")": depth -= 1
            index += 1
        if depth: continue
        close_paren = index - 1
        brace = source.find("{", close_paren)
        semicolon = source.find(";", close_paren)
        if brace < 0 or (semicolon >= 0 and semicolon < brace) or brace - close_paren > 240:
            continue
        line_start = source.rfind("\n", 0, position) + 1
        prefix = source[line_start:position].strip()
        if not prefix or "=" in prefix or prefix.endswith(("return", "new")):
            continue
        body_depth = 0
        for finish in range(brace, len(source)):
            if source[finish] == "{": body_depth += 1
            elif source[finish] == "}":
                body_depth -= 1
                if body_depth == 0:
                    return source[line_start:finish + 1]
    return None


def _attach_java_evidence(evidence, java_root: Path):
    """Attach compact Java method evidence; Smali remains bytecode backup."""
    enriched = []
    for item in evidence.methods:
        java_file, java_source = _java_source_for_method(java_root, item.method.class_descriptor)
        if java_source is not None:
            java_source = _extract_java_method(java_source, item.method.name)
        enriched.append(replace(item, java_file=java_file, java_code=java_source))
    return replace(evidence, methods=tuple(enriched), evidence_scope="jadx_java_primary_smali_supplementary")

def run_analysis(
    apk_path: str | Path,
    *,
    behaviour_key: str = "sms_exfiltration",
    output_path: str | Path | None = None,
    apktool_output: str | Path | None = None,
    jadx_output: str | Path | None = None,
    jadx_executable: str = "jadx",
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
        java_destination = Path(jadx_output) if jadx_output else (
            Path("build") / "java" / apk.stem
        )
        with span("apk_analysis.decompile.jadx"):
            java_root = decompile_java(apk, java_destination, jadx_executable=jadx_executable)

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

        if evaluator is None:
            evaluator = GeminiCandidateEvaluator(model=model)

        results, failures = [], []
        for candidate in groups:
            candidate_started = time.perf_counter()
            with span("apk_analysis.candidate.prepare_evidence"):
                evidence = build_candidate_evidence(
                    smali_root, methods, candidate, behaviour_key=behaviour_key
                )
                evidence = _attach_java_evidence(evidence, java_root)
                prompt, _ = _evidence_prompt(evidence)
            measurement = measure_prompt_tokens(prompt, budget=token_budget, client=getattr(evaluator, "_client", None), model=model)
            base = {
                "rank": candidate.rank,
                "heuristic_score": candidate.score,
                "methods": [f"{m.class_descriptor}->{m.name}{m.descriptor}" for m in candidate.methods],
                "token_measurement": asdict(measurement),
                "java_methods_available": sum(1 for m in evidence.methods if m.java_code),
                "smali_methods_available": len(evidence.methods),
                "evidence_index": build_evidence_index(evidence),
            }
            if not measurement.within_budget:
                results.append({**base, "status": "budget_exceeded", "assessment": None})
                continue

            last_error = None
            for attempt in range(max_retries + 1):
                try:
                    with span("apk_analysis.llm.evaluate_candidate"):
                        result = evaluator.evaluate(evidence)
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
                "jadx_output": str(java_root),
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

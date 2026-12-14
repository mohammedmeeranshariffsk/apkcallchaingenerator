"""Command-line interface for complete APK behaviour analysis."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from apkcallchaingenerator.pipeline import run_analysis


class _CliProgress:
    def __init__(self) -> None:
        self.started = time.perf_counter()
        self.step = 0

    def __call__(self, message: str) -> None:
        self.step += 1
        elapsed = time.perf_counter() - self.started
        print(f"[{self.step:02d} +{elapsed:7.1f}s] {message}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkcallchaingenerator",
        description="Discover and evaluate Android APK behaviour call chains.",
    )
    parser.add_argument("apk", type=Path, help="APK file to analyse.")
    parser.add_argument("-o", "--output", type=Path, help="JSON report output path.")
    parser.add_argument("--behaviour", default="sms_exfiltration", help="Behaviour catalogue key.")
    parser.add_argument("--model", default="gemini-2.5-flash", help="Gemini model name.")
    parser.add_argument("--max-candidates", type=int, default=30)
    parser.add_argument("--max-depth", type=int, default=30)
    parser.add_argument("--token-budget", type=int, default=12000, help="Maximum input tokens per candidate.")
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--apktool-output", type=Path)

    parser.add_argument(
        "--local-agentic", action="store_true",
        help="Run bounded local-LLM investigation instead of Gemini candidate evaluation.",
    )
    parser.add_argument(
        "--hypothesis", default=None,
        help="Initial investigation hypothesis (required with --local-agentic).",
    )
    parser.add_argument(
        "--local-base-url", default="http://127.0.0.1:8080/v1",
        help="OpenAI-compatible llama-server base URL.",
    )
    parser.add_argument("--local-model", default="qwen2.5-coder-7b-instruct", help="Local model label.")
    parser.add_argument("--investigation-rounds", type=int, default=8)
    parser.add_argument("--max-tool-calls", type=int, default=24)
    parser.add_argument(
        "--local-timeout-seconds", type=float, default=1500.0,
        help="Timeout for each local LLM request in seconds (default: 1500 = 25 minutes).",
    )
    return parser


def _run_local_agentic(args: argparse.Namespace, progress: _CliProgress) -> int:
    if not args.hypothesis or not args.hypothesis.strip():
        raise ValueError("--hypothesis is required when --local-agentic is enabled.")
    if args.investigation_rounds < 1 or args.max_tool_calls < 1:
        raise ValueError("Investigation rounds and tool-call limits must be positive.")
    if args.local_timeout_seconds <= 0:
        raise ValueError("--local-timeout-seconds must be greater than zero.")

    from apkcallchaingenerator.configuration import load_tool_paths
    from apkcallchaingenerator.decompilation import decompile_apk_with_result
    from apkcallchaingenerator.investigation import (
        AgenticInvestigator,
        LocalLlamaCppClient,
        StaticInvestigationTools,
        investigation_report_to_dict,
    )
    from apkcallchaingenerator.smali import extract_smali_tree

    apk = args.apk.expanduser().resolve()
    if not apk.is_file():
        raise FileNotFoundError(f"APK not found: {apk}")
    progress("Decoding APK with Apktool.")
    decoded = decompile_apk_with_result(
        apk, load_tool_paths(), args.apktool_output, progress_callback=progress
    )
    progress("Extracting Smali methods and building the call graph.")
    methods = extract_smali_tree(decoded.output_dir)
    progress(f"Parsed {len(methods)} methods.")
    tools = StaticInvestigationTools(decoded.output_dir, methods)
    client = LocalLlamaCppClient(
        base_url=args.local_base_url,
        model=args.local_model,
        timeout=args.local_timeout_seconds,
    )
    progress(
        f"Local LLM request timeout: {args.local_timeout_seconds:g} seconds "
        f"({args.local_timeout_seconds / 60:g} minutes)."
    )
    progress("Starting bounded local-LLM investigation.")
    report = AgenticInvestigator(
        client, tools,
        max_rounds=args.investigation_rounds,
        max_tool_calls=args.max_tool_calls,
    ).investigate(args.behaviour, args.hypothesis)

    output = args.output or apk.with_suffix(".investigation.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(investigation_report_to_dict(report), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"Investigation report: {output}")
    print(f"Assessment: {report.assessment}")
    print(f"Evidence references: {', '.join(report.evidence_references) or 'none'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    progress = _CliProgress()
    try:
        if args.local_agentic:
            return _run_local_agentic(args, progress)
        report, output = run_analysis(
            args.apk,
            behaviour_key=args.behaviour,
            output_path=args.output,
            apktool_output=args.apktool_output,
            model=args.model,
            max_candidates=args.max_candidates,
            max_depth=args.max_depth,
            token_budget=args.token_budget,
            max_retries=args.max_retries,
            progress_callback=progress,
        )
    except Exception as exc:
        print(f"Analysis failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(f"Analysis report: {output}")
    print(f"Candidates: {len(report['candidates'])}")
    return 0

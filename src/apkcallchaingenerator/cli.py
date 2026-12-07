"""Command-line interface for complete APK behaviour analysis."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from apkcallchaingenerator.pipeline import run_analysis


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkcallchaingenerator",
        description="Discover and evaluate Android APK behaviour call chains.",
    )
    parser.add_argument("apk", type=Path, help="APK file to analyse.")
    parser.add_argument("-o", "--output", type=Path, help="JSON report output path.")
    parser.add_argument("--behaviour", default="sms_exfiltration", help="Behaviour catalogue key.")
    parser.add_argument("--model", default="gemini-2.5-flash", help="Gemini model name.")
    parser.add_argument("--jadx", default="jadx", help="JADX executable on PATH.")
    parser.add_argument("--max-candidates", type=int, default=30)
    parser.add_argument("--max-depth", type=int, default=30)
    parser.add_argument("--token-budget", type=int, default=12000, help="Maximum input tokens per candidate.")
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--apktool-output", type=Path)
    parser.add_argument("--jadx-output", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report, output = run_analysis(
            args.apk,
            behaviour_key=args.behaviour,
            output_path=args.output,
            apktool_output=args.apktool_output,
            jadx_output=args.jadx_output,
            jadx_executable=args.jadx,
            model=args.model,
            max_candidates=args.max_candidates,
            max_depth=args.max_depth,
            token_budget=args.token_budget,
            max_retries=args.max_retries,
        )
    except Exception as exc:
        print(f"Analysis failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(f"Analysis report: {output}")
    print(f"Candidates: {report['summary']['candidate_count']}")
    print(f"Evaluated: {report['summary']['evaluated_count']}")
    print(f"Status counts: {report['summary']['status_counts']}")
    return 0

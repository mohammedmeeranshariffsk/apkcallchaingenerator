"""Minimal reviewer-facing report serialization."""

from __future__ import annotations

import json
from pathlib import Path


def build_analysis_report(*, behaviour_title: str, candidates: list[dict]) -> dict:
    """Return only call chains and reviewer-facing LLM assessments."""
    return {
        "behaviour_title": behaviour_title,
        "candidates": [
            {
                "call_chain": list(candidate["call_chain"]),
                "summary": candidate["summary"],
                "assessment": candidate["assessment"],
            }
            for candidate in candidates
        ],
    }


def write_analysis_report(report: dict, output_path: str | Path) -> Path:
    destination = Path(output_path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return destination

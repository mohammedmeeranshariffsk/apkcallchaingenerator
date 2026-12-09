"""Reviewer-facing analysis report serialization."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def build_analysis_report(
    *,
    behaviour_title: str,
    candidates: list[dict],
    discovery: dict[str, Any] | None = None,
) -> dict:
    """Serialize reviewer assessments and optional candidate-discovery diagnostics.

    Discovery diagnostics are kept separate from candidate assessments: indicator
    matches and call-graph reachability are not proof of data flow or behaviour.
    """
    report = {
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
    if discovery is not None:
        report["discovery"] = discovery
    return report


def write_analysis_report(report: dict, output_path: str | Path) -> Path:
    destination = Path(output_path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return destination

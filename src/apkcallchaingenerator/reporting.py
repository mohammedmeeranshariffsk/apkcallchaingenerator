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
    potential_call_chains: list[dict] | None = None,
) -> dict:
    """Serialize reviewer assessments and optional candidate-discovery diagnostics.

    Discovery diagnostics are kept separate from candidate assessments: indicator
    matches and call-graph reachability are not proof of data flow or behaviour.
    """
    serialized_candidates = []
    for candidate in candidates:
        serialized = {
            "call_chain": list(candidate["call_chain"]),
            "summary": candidate["summary"],
            "assessment": candidate["assessment"],
        }
        if "call_edges" in candidate:
            serialized["call_edges"] = candidate["call_edges"]
        for field in (
            "classification", "maliciousness_score", "reasoning",
            "evidence_references", "missing_evidence", "limitations",
            "investigation_evidence",
        ):
            if field in candidate and candidate[field] not in ("", None):
                serialized[field] = candidate[field]
        serialized_candidates.append(serialized)

    report = {
        "behaviour_title": behaviour_title,
        "candidates": serialized_candidates,
    }
    if potential_call_chains is not None:
        report["potential_call_chains"] = potential_call_chains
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

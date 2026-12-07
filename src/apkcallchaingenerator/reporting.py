"""Structured JSON analysis report serialization."""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _plain(value: Any) -> Any:
    if is_dataclass(value):
        return _plain(asdict(value))
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    if hasattr(value, "__dict__"):
        return _plain(vars(value))
    return value


def build_analysis_report(
    *,
    apk_path: str | Path,
    behaviour_key: str,
    decompilation: dict,
    discovery: dict,
    evaluations: list[dict],
    failures: list[dict],
    configuration: dict,
) -> dict:
    counts = {"supported": 0, "inconclusive": 0, "not_supported": 0, "budget_exceeded": 0, "failed": 0}
    for item in evaluations:
        status = item.get("status", item.get("assessment", "failed"))
        counts[status] = counts.get(status, 0) + 1
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "apk": {"path": str(Path(apk_path).resolve()), "sha256": decompilation.get("sha256")},
        "behaviour": {"key": behaviour_key},
        "decompilation": _plain(decompilation),
        "discovery": _plain(discovery),
        "summary": {
            "candidate_count": discovery.get("candidate_count", 0),
            "evaluated_count": sum(1 for item in evaluations if item.get("assessment")),
            "status_counts": counts,
        },
        "candidate_results": _plain(evaluations),
        "failures": _plain(failures),
        "configuration": _plain(configuration),
        "interpretation_limits": [
            "Candidate call chains represent method-level call-graph reachability, not proven data flow.",
            "Java is JADX-reconstructed source and may contain decompiler inaccuracies.",
            "Smali is retained as bytecode-level supplementary evidence.",
            "Static evidence does not prove runtime execution or successful exfiltration.",
            "LLM assessments are evidence interpretations and require analyst validation.",
        ],
    }


def write_analysis_report(report: dict, output_path: str | Path) -> Path:
    destination = Path(output_path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return destination

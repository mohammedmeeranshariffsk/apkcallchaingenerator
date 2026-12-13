"""Map Smali-only LLM evidence identifiers to source locations."""

from __future__ import annotations


def build_evidence_index(evidence) -> dict[str, dict]:
    """Map evidence identifiers from the Smali-only LLM prompt to locations."""
    index = {}
    for i, item in enumerate(evidence.methods, 1):
        method = item.method
        signature = f"{method.class_descriptor}->{method.name}{method.descriptor}"
        index[f"M{i}"] = {
            "kind": "smali_method",
            "file": item.smali_file,
            "start_line": item.start_line,
            "end_line": item.end_line,
            "method": signature,
        }
    for i, item in enumerate(evidence.api_calls, 1):
        index[f"A{i}"] = {
            "kind": "api_callsite",
            "role": item.role,
            "file": item.smali_file,
            "line": item.line_number,
            "caller": f"{item.caller.class_descriptor}->{item.caller.name}{item.caller.descriptor}",
            "target": f"{item.target.class_descriptor}->{item.target.name}{item.target.descriptor}",
        }
    for i, item in enumerate(evidence.route_calls, 1):
        index[f"C{i}"] = {
            "kind": "internal_callsite",
            "edge_kind": item.edge_kind,
            "file": item.smali_file,
            "line": item.line_number,
            "caller": f"{item.caller.class_descriptor}->{item.caller.name}{item.caller.descriptor}",
            "callee": f"{item.callee.class_descriptor}->{item.callee.name}{item.callee.descriptor}",
        }
    return index

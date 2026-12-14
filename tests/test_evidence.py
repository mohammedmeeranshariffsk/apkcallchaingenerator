import json

import pytest

from apkcallchaingenerator.behaviour_analysis import ApiIndicatorMatch, CandidateCallPath
from apkcallchaingenerator.callgraph import CallEdge
from apkcallchaingenerator.candidate_ranking import group_and_rank_candidate_paths
from apkcallchaingenerator.catalogue import ApiIndicator
from apkcallchaingenerator.evidence_index import build_evidence_index
from apkcallchaingenerator.evidence import (
    EvidenceExtractionError,
    build_candidate_evidence,
    candidate_evidence_to_dict,
)
from apkcallchaingenerator.smali import extract_smali_tree


def _method_ref(owner, name, descriptor="()V"):
    from apkcallchaingenerator.smali import MethodReference
    return MethodReference(owner, name, descriptor)


def _match(role, caller, target, file, line):
    edge = CallEdge(caller, target, "invoke-virtual", ("v0",), file, line)
    indicator = ApiIndicator(target.class_descriptor, (target.name,))
    return ApiIndicatorMatch(role, indicator, caller, edge)


def _fixture(tmp_path):
    root = tmp_path / "decoded"
    reader_file = root / "smali" / "app" / "Reader.smali"
    sender_file = root / "smali" / "app" / "Sender.smali"
    reader_file.parent.mkdir(parents=True)
    reader_file.write_text(
        ".class public Lapp/Reader;\n"
        ".super Ljava/lang/Object;\n"
        ".method public read()V\n"
        "    .locals 1\n"
        "    invoke-virtual {v0}, Landroid/database/Cursor;->getString(I)Ljava/lang/String;\n"
        "    invoke-static {}, Lapp/Sender;->send()V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    sender_file.write_text(
        ".class public Lapp/Sender;\n"
        ".super Ljava/lang/Object;\n"
        ".method public static send()V\n"
        "    .locals 1\n"
        "    invoke-virtual {v0}, Ljava/io/OutputStream;->write([B)V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    definitions = extract_smali_tree(root)
    reader = definitions[0].method
    sender = definitions[1].method
    source_api = _method_ref("Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;")
    sink_api = _method_ref("Ljava/io/OutputStream;", "write", "([B)V")
    source = _match("source", reader, source_api, "smali/app/Reader.smali", 5)
    sink = _match("sink", sender, sink_api, "smali/app/Sender.smali", 4)
    call_edge = CallEdge(
        reader, sender, "invoke-static", (), "smali/app/Reader.smali", 6
    )
    path = CandidateCallPath(source, sink, (reader, sender), (call_edge,))
    candidate = group_and_rank_candidate_paths((path,))[0]
    return root, definitions, candidate, reader, sender


def test_extracts_complete_route_methods_and_callsite_evidence(tmp_path):
    root, definitions, candidate, reader, sender = _fixture(tmp_path)

    evidence = build_candidate_evidence(
        root, definitions, candidate, behaviour_key="sms_exfiltration"
    )

    assert [item.method for item in evidence.methods] == [reader, sender]
    assert all(item.code.startswith(".method") for item in evidence.methods)
    assert all(item.code.endswith(".end method") for item in evidence.methods)
    assert [(item.role, item.line_number) for item in evidence.api_calls] == [
        ("sink", 4), ("source", 5)
    ]
    assert len(evidence.route_calls) == 1
    assert evidence.route_calls[0].caller == reader
    assert evidence.route_calls[0].callee == sender
    assert evidence.total_characters == sum(len(item.code) for item in evidence.methods)
    assert evidence.evidence_scope == "static_smali_source"
    assert evidence.truncated is False
    payload = candidate_evidence_to_dict(evidence)
    assert payload["behaviour_key"] == "sms_exfiltration"
    assert json.loads(json.dumps(payload))["methods"][0]["method"]["name"] == "read"


def test_applies_per_method_and_total_character_limits(tmp_path):
    root, definitions, candidate, _, _ = _fixture(tmp_path)

    evidence = build_candidate_evidence(
        root, definitions, candidate, behaviour_key="sms_exfiltration",
        max_method_chars=45, max_total_chars=60,
    )

    assert evidence.truncated is True
    assert evidence.total_characters <= 60
    assert all(len(item.code) <= 45 for item in evidence.methods)


def test_rejects_missing_method_definition(tmp_path):
    root, definitions, candidate, _, _ = _fixture(tmp_path)

    with pytest.raises(EvidenceExtractionError, match="definition missing"):
        build_candidate_evidence(
            root, definitions[:1], candidate, behaviour_key="sms_exfiltration"
        )


def test_rejects_invalid_character_budgets(tmp_path):
    root, definitions, candidate, _, _ = _fixture(tmp_path)

    with pytest.raises(ValueError, match="max_total_chars"):
        build_candidate_evidence(
            root, definitions, candidate, behaviour_key="sms_exfiltration",
            max_total_chars=0,
        )


def test_rejects_unsafe_smali_paths(tmp_path):
    root, definitions, candidate, _, _ = _fixture(tmp_path)
    from dataclasses import replace

    unsafe_definition = replace(
        definitions[0], smali_file="../outside.smali"
    )
    with pytest.raises(EvidenceExtractionError, match="Unsafe Smali path"):
        build_candidate_evidence(
            root, (unsafe_definition, definitions[1]), candidate,
            behaviour_key="sms_exfiltration",
        )

def test_evidence_index_uses_only_smali_identifiers(tmp_path):
    root, definitions, candidate, reader, sender = _fixture(tmp_path)
    evidence = build_candidate_evidence(
        root, definitions, candidate, behaviour_key="sms_exfiltration"
    )

    index = build_evidence_index(evidence)

    assert {"M1", "M2", "A1", "A2", "C1"} <= set(index)
    assert all(not key.startswith("J") for key in index)
    assert index["M1"]["kind"] == "smali_method"
    assert index["M1"]["method"].endswith("->read()V")
    assert index["M2"]["method"].endswith("->send()V")



def test_default_evidence_includes_full_method_bodies_without_implicit_truncation(tmp_path):
    root, definitions, candidate, _, _ = _fixture(tmp_path)
    source = root / definitions[0].smali_file
    content = source.read_text(encoding="utf-8")
    content = content.replace(
        "    return-void\\n.end method",
        "    const-string v0, \"" + ("X" * 13_000) + "\"\\n"
        "    return-void\\n.end method",
        1,
    )
    source.write_text(content, encoding="utf-8")

    evidence = build_candidate_evidence(
        root, definitions, candidate, behaviour_key="sms_exfiltration"
    )

    assert len(evidence.methods) == len(candidate.methods)
    assert len(evidence.methods[0].code) > 12_000
    assert evidence.methods[0].code.endswith(".end method")
    assert evidence.truncated is False

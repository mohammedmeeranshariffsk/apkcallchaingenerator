import pytest
from dataclasses import replace

from apkcallchaingenerator.callgraph import build_call_graph
from apkcallchaingenerator.evaluation import CandidateEvaluationError, LocalCandidateEvaluator
from apkcallchaingenerator.evidence import build_candidate_evidence
from apkcallchaingenerator.investigation import StaticInvestigationTools
from test_evidence import _fixture


def _setup(tmp_path):
    root, definitions, candidate, _, _ = _fixture(tmp_path)
    graph = build_call_graph(definitions)
    evidence = build_candidate_evidence(
        root, definitions, candidate, behaviour_key="sms_exfiltration"
    )
    tools = StaticInvestigationTools(root, definitions, graph)
    return root, definitions, candidate, graph, evidence, tools


def _final():
    return (
        '{"action":"final","classification":"suspicious",'
        '"maliciousness_score":72,"summary":"The candidate warrants review.",'
        '"reasoning":"The route is reachable but register-level data transfer is not established.",'
        '"evidence_references":["M1","M2"],"missing_evidence":["A value connection"],'
        '"limitations":["Static analysis only"]}'
    )


def test_local_evaluator_sends_full_candidate_methods_and_scores_result(tmp_path):
    _, _, candidate, _, evidence, tools = _setup(tmp_path)

    class FakeClient:
        model = "fake-gemma"

        def __init__(self):
            self.messages = []

        def complete(self, messages):
            self.messages.append(messages)
            return _final()

    client = FakeClient()
    result = LocalCandidateEvaluator(client, tools, max_tool_calls=0).evaluate(evidence)

    initial_prompt = client.messages[0][1]["content"]
    assert all(
        f"{method.class_descriptor}->{method.name}{method.descriptor}" in initial_prompt
        for method in candidate.methods
    )
    assert "[M1] SMALI BYTECODE EVIDENCE" in initial_prompt
    assert "[M2] SMALI BYTECODE EVIDENCE" in initial_prompt
    assert result.classification == "suspicious"
    assert result.maliciousness_score == 72
    assert result.confidence == 0.0  # Risk score is not calibrated confidence.
    assert result.assessment == "inconclusive"
    assert result.evidence_references == ("M1", "M2")


def test_local_evaluator_caps_tools_at_four_per_candidate_and_preserves_graph(tmp_path):
    _, definitions, _, graph, evidence, tools = _setup(tmp_path)
    original_edges = tuple(graph.edges)
    method = f"{definitions[0].method.class_descriptor}->{definitions[0].method.name}{definitions[0].method.descriptor}"

    class FakeClient:
        model = "fake-gemma"

        def __init__(self):
            self.responses = []
            for _ in range(2):
                self.responses.extend([
                    '{"action":"tool","tool":"find_callers","arguments":{"method":"' + method + '"},"reason":"Inspect callers"}',
                    '{"action":"tool","tool":"find_callees","arguments":{"method":"' + method + '"},"reason":"Inspect callees"}',
                    '{"action":"tool","tool":"get_method","arguments":{"method":"' + method + '"},"reason":"Read method"}',
                    '{"action":"tool","tool":"search_smali","arguments":{"query":"Cursor"},"reason":"Search API use"}',
                    _final(),
                ])

        def complete(self, messages):
            return self.responses.pop(0)

    calls = []
    original_run = tools.run

    def counted_run(name, arguments):
        calls.append(name)
        return original_run(name, arguments)

    tools.run = counted_run
    evaluator = LocalCandidateEvaluator(FakeClient(), tools, max_tool_calls=4)
    first = evaluator.evaluate(evidence)
    second = evaluator.evaluate(replace(evidence, rank=evidence.rank + 1))

    assert len(calls) == 8
    assert calls == ["find_callers", "find_callees", "get_method", "search_smali"] * 2
    assert len(first.investigation_evidence) == 4
    assert len(second.investigation_evidence) == 4
    assert tuple(graph.edges) == original_edges


def test_local_evaluator_never_executes_a_fifth_tool_request(tmp_path):
    _, definitions, _, _, evidence, tools = _setup(tmp_path)
    method = f"{definitions[0].method.class_descriptor}->{definitions[0].method.name}{definitions[0].method.descriptor}"

    class FakeClient:
        model = "fake-gemma"

        def __init__(self):
            self.responses = [
                '{"action":"tool","tool":"find_callers","arguments":{"method":"' + method + '"}}',
                '{"action":"tool","tool":"find_callees","arguments":{"method":"' + method + '"}}',
                '{"action":"tool","tool":"get_method","arguments":{"method":"' + method + '"}}',
                '{"action":"tool","tool":"search_smali","arguments":{"query":"Cursor"}}',
                '{"action":"tool","tool":"search_smali","arguments":{"query":"OutputStream"}}',
                _final(),
            ]

        def complete(self, messages):
            return self.responses.pop(0)

    calls = []
    original_run = tools.run

    def counted_run(name, arguments):
        calls.append(name)
        return original_run(name, arguments)

    tools.run = counted_run
    result = LocalCandidateEvaluator(FakeClient(), tools, max_tool_calls=4).evaluate(evidence)

    assert len(calls) == 4
    assert len(result.investigation_evidence) == 4


def test_local_evaluator_rejects_budget_above_four(tmp_path):
    _, _, _, _, _, tools = _setup(tmp_path)

    with pytest.raises(ValueError, match="between 0 and 4"):
        LocalCandidateEvaluator(object(), tools, max_tool_calls=5)


def test_local_candidate_tool_budget_is_not_reset_by_retry(tmp_path):
    _, definitions, _, _, evidence, tools = _setup(tmp_path)
    method = f"{definitions[0].method.class_descriptor}->{definitions[0].method.name}{definitions[0].method.descriptor}"

    class FakeClient:
        model = "fake-gemma"

        def __init__(self):
            self.responses = [
                '{"action":"tool","tool":"find_callers","arguments":{"method":"' + method + '"}}',
                '{"action":"tool","tool":"find_callees","arguments":{"method":"' + method + '"}}',
                '{"action":"tool","tool":"get_method","arguments":{"method":"' + method + '"}}',
                '{"action":"tool","tool":"search_smali","arguments":{"query":"Cursor"}}',
                _final(),
                _final(),
            ]

        def complete(self, messages):
            return self.responses.pop(0)

    calls = []
    original_run = tools.run

    def counted_run(name, arguments):
        calls.append(name)
        return original_run(name, arguments)

    tools.run = counted_run
    evaluator = LocalCandidateEvaluator(FakeClient(), tools, max_tool_calls=4)
    first = evaluator.evaluate(evidence)
    retry = evaluator.evaluate(evidence)

    assert len(calls) == 4
    assert len(first.investigation_evidence) == 4
    assert len(retry.investigation_evidence) == 4
    assert retry.evidence_references == ("M1", "M2")


def test_cli_defaults_to_four_additional_tool_calls():
    from apkcallchaingenerator.cli import build_parser

    args = build_parser().parse_args(["sample.apk", "--local-agentic", "--hypothesis", "Inspect loader"])
    assert args.max_tool_calls == 4


def test_analysis_report_preserves_local_score_and_investigation_evidence():
    from apkcallchaingenerator.reporting import build_analysis_report

    report = build_analysis_report(
        behaviour_title="Dynamic code loading",
        candidates=[{
            "call_chain": ["Lapp/Loader;->load()V"],
            "call_edges": [],
            "summary": "Review required.",
            "assessment": "inconclusive",
            "classification": "suspicious",
            "maliciousness_score": 72,
            "reasoning": "The loader is reachable but its payload is unresolved.",
            "evidence_references": ["M1", "E001"],
            "missing_evidence": ["Resolved dexPath"],
            "limitations": ["Static analysis only"],
            "investigation_evidence": [{"evidence_id": "E001", "tool": "get_method"}],
        }],
    )

    candidate = report["candidates"][0]
    assert candidate["classification"] == "suspicious"
    assert candidate["maliciousness_score"] == 72
    assert candidate["evidence_references"] == ["M1", "E001"]
    assert candidate["investigation_evidence"][0]["evidence_id"] == "E001"

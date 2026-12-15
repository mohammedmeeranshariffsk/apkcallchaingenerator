import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from apkcallchaingenerator.evaluation import (
    CandidateEvaluationError,
    GeminiCandidateEvaluator,
    _evidence_prompt,
    evaluation_to_dict,
)
from apkcallchaingenerator.evidence import build_candidate_evidence
from apkcallchaingenerator.static_indicators import StaticIndicatorMatch
from test_evidence import _fixture


class FakeGeminiClient:
    def __init__(self, response_text):
        self.response_text = response_text
        self.calls = []
        self.models = self

    def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(text=self.response_text)


def _valid_response(**overrides):
    result = {
        "assessment": "inconclusive",
        "confidence": 0.62,
        "summary": "The candidate contains SMS-related source and output-related sink calls.",
        "reasoning": "The call chain is reachable, but the supplied methods do not establish that the SMS value is passed to the output operation.",
        "evidence_references": ["M1", "M2", "A1", "A2", "C1"],
        "missing_evidence": ["A visible value connection from the SMS read to the output operation."],
        "limitations": ["Static analysis cannot prove runtime execution."],
    }
    result.update(overrides)
    return json.dumps(result)


def _evidence(tmp_path):
    root, definitions, candidate, _, _ = _fixture(tmp_path)
    return build_candidate_evidence(
        root, definitions, candidate, behaviour_key="sms_exfiltration"
    )


def test_gemini_evaluator_sends_structured_prompt_and_returns_validated_result(tmp_path):
    evidence = _evidence(tmp_path)
    client = FakeGeminiClient(_valid_response())
    evaluator = GeminiCandidateEvaluator(client=client)
    result = evaluator.evaluate(evidence)

    assert result.assessment == "inconclusive"
    assert result.behaviour_key == "sms_exfiltration"
    assert result.model == "gemini-3.5-flash-lite"
    assert result.evidence_references == ("M1", "M2", "A1", "A2", "C1")
    assert client.calls[0]["config"]["response_mime_type"] == "application/json"
    assert "Do not assume that a source API and sink API" in client.calls[0]["contents"]
    assert "Landroid/database/Cursor;" in client.calls[0]["contents"]
    assert evaluation_to_dict(result)["assessment"] == "inconclusive"


def test_prompt_marks_truncated_evidence_and_returns_allowed_ids(tmp_path):
    evidence = _evidence(tmp_path)
    prompt, valid_ids = _evidence_prompt(evidence)
    assert "Truncated: False" in prompt
    assert valid_ids == {"M1", "M2", "A1", "A2", "C1"}


def test_rejects_invalid_json_response(tmp_path):
    evaluator = GeminiCandidateEvaluator(client=FakeGeminiClient("not json"))
    with pytest.raises(CandidateEvaluationError, match="invalid JSON"):
        evaluator.evaluate(_evidence(tmp_path))


def test_rejects_unknown_evidence_references(tmp_path):
    evaluator = GeminiCandidateEvaluator(
        client=FakeGeminiClient(_valid_response(evidence_references=["M99"]))
    )
    with pytest.raises(CandidateEvaluationError, match="unknown evidence IDs"):
        evaluator.evaluate(_evidence(tmp_path))


def test_rejects_supported_assessment_without_citations(tmp_path):
    evaluator = GeminiCandidateEvaluator(
        client=FakeGeminiClient(_valid_response(
            assessment="supported", evidence_references=[]
        ))
    )
    with pytest.raises(CandidateEvaluationError, match="must cite"):
        evaluator.evaluate(_evidence(tmp_path))


def test_rejects_invalid_confidence_and_assessment(tmp_path):
    bad_confidence = GeminiCandidateEvaluator(
        client=FakeGeminiClient(_valid_response(confidence=1.5))
    )
    with pytest.raises(CandidateEvaluationError, match="between 0 and 1"):
        bad_confidence.evaluate(_evidence(tmp_path / "bad_confidence"))

    bad_assessment = GeminiCandidateEvaluator(
        client=FakeGeminiClient(_valid_response(assessment="confirmed"))
    )
    with pytest.raises(CandidateEvaluationError, match="Invalid assessment"):
        bad_assessment.evaluate(_evidence(tmp_path / "bad_assessment"))


def test_rejects_empty_model_response(tmp_path):
    evaluator = GeminiCandidateEvaluator(client=FakeGeminiClient("  "))
    with pytest.raises(CandidateEvaluationError, match="empty response"):
        evaluator.evaluate(_evidence(tmp_path))


def test_prompt_uses_smali_as_the_only_code_evidence(tmp_path):
    evidence = _evidence(tmp_path)
    prompt, valid_ids = _evidence_prompt(evidence)

    assert "[M1] SMALI BYTECODE EVIDENCE" in prompt
    assert "BEGIN SMALI" in prompt
    assert "[J1]" not in prompt
    assert "BEGIN JAVA" not in prompt
    assert valid_ids == {"M1", "M2", "A1", "A2", "C1"}



def test_prompt_includes_package_indicators_as_separate_citations(tmp_path):
    evidence = _evidence(tmp_path)
    evidence = replace(
        evidence,
        static_indicators=(
            StaticIndicatorMatch(
                role="source",
                kind="manifest_permission",
                value="android.permission.READ_SMS",
                file="AndroidManifest.xml",
                line_number=4,
            ),
        ),
    )

    prompt, valid_ids = _evidence_prompt(evidence)

    assert "[S1] PACKAGE-LEVEL STATIC INDICATOR" in prompt
    assert "android.permission.READ_SMS" in prompt
    assert "not a callsite or proof of data flow" in prompt
    assert "S1" in valid_ids

class FallbackGeminiClient:
    def __init__(self, response_text):
        self.response_text = response_text
        self.calls = []
        self.models = self

    def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs["model"] == "gemini-3.5-flash-lite":
            raise RuntimeError("simulated primary model failure")
        return SimpleNamespace(text=self.response_text)


def test_gemini_evaluator_uses_fallback_model_after_primary_failure(tmp_path):
    evidence = _evidence(tmp_path)
    client = FallbackGeminiClient(_valid_response())
    evaluator = GeminiCandidateEvaluator(
        client=client,
        model="gemini-3.5-flash-lite",
        fallback_model="gemini-3.1-flash-lite",
    )

    result = evaluator.evaluate(evidence)

    assert [call["model"] for call in client.calls] == [
        "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
    ]
    assert result.model == "gemini-3.1-flash-lite"


def test_gemini_evaluator_rejects_same_primary_and_fallback_model():
    with pytest.raises(ValueError, match="differ"):
        GeminiCandidateEvaluator(
            client=FakeGeminiClient(_valid_response()),
            model="gemini-3.5-flash-lite",
            fallback_model="gemini-3.5-flash-lite",
        )



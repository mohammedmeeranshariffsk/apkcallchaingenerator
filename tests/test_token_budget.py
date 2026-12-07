from types import SimpleNamespace

from apkcallchaingenerator.token_budget import measure_prompt_tokens


class FakeModels:
    def count_tokens(self, **kwargs):
        return SimpleNamespace(total_tokens=42)


class FakeClient:
    models = FakeModels()


def test_token_measurement_uses_provider_count_when_available():
    result = measure_prompt_tokens("hello", budget=50, client=FakeClient())
    assert result.input_tokens == 42
    assert result.method == "gemini_count_tokens"
    assert result.within_budget is True


def test_token_measurement_falls_back_to_conservative_estimate():
    result = measure_prompt_tokens("a" * 300, budget=50)
    assert result.input_tokens == 100
    assert result.method == "character_estimate_3_chars_per_token"
    assert result.within_budget is False


def test_token_budget_rejects_non_positive_budget():
    import pytest
    with pytest.raises(ValueError):
        measure_prompt_tokens("prompt", budget=0)

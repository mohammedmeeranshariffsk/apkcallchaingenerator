"""Token measurement and per-candidate prompt budget enforcement."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class TokenMeasurement:
    input_tokens: int
    method: str
    within_budget: bool
    budget: int


def measure_prompt_tokens(
    prompt: str,
    *,
    budget: int,
    client: Any | None = None,
    model: str = "gemini-2.5-flash",
) -> TokenMeasurement:
    if budget < 1:
        raise ValueError("Token budget must be at least 1.")
    if client is not None:
        try:
            result = client.models.count_tokens(model=model, contents=prompt)
            count = getattr(result, "total_tokens", None)
            if isinstance(count, int) and count >= 0:
                return TokenMeasurement(count, "gemini_count_tokens", count <= budget, budget)
        except Exception:
            pass
    # Conservative, deterministic fallback. The report labels this estimate.
    count = max(1, (len(prompt) + 2) // 3)
    return TokenMeasurement(count, "character_estimate_3_chars_per_token", count <= budget, budget)

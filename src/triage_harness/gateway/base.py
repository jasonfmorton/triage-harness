"""Provider-neutral request/response types for the model gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class PlanRequest:
    workflow: str
    system: str
    messages: list[dict[str, str]]  # [{"role": "user"|"assistant", "content": str}]
    json_schema: dict[str, Any]
    max_tokens: int = 16_000
    # Structured view of the same state. Real models ignore it; the deterministic
    # baseline planner and the red-team "compromised planner" read it.
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelResponse:
    text: str  # JSON text of a Plan
    provider: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: float = 0.0
    refused: bool = False
    stop_reason: str = ""
    cost_usd: float = 0.0


class ProviderError(RuntimeError):
    """Transient or configuration failure; the gateway may fall back."""


class ModelProvider(Protocol):
    name: str
    model: str
    # Where inference runs. "external" providers get redacted prompts.
    boundary: str

    def complete(self, req: PlanRequest) -> ModelResponse: ...

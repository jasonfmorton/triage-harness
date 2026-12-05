"""Model providers behind the gateway.

* ``AnthropicProvider``      commercial API (Claude on the Anthropic API)
* ``CloudClaudeProvider``    the same model family hosted in our cloud tenancy
                             (Google Vertex AI or Amazon Bedrock)
* ``VLLMProvider``           an open-weight model we serve ourselves with vLLM
* ``BaselineProvider``       deterministic rule-based planner (no model). The
                             floor every model route must beat in evals.
* ``ScriptedProvider``       replays canned plans; used by tests and red-team.
"""

from __future__ import annotations

import copy
import json
import os
import time
from collections.abc import Callable, Iterable
from typing import Any

import httpx

from .base import ModelResponse, PlanRequest, ProviderError

# USD per million tokens (input, output). Partner-hosted pricing differs; set
# TRIAGE_PRICE_<ROUTE>="in,out" to override for cost reporting.
_PRICES = {
    "claude-opus-5-5": (4.0, 20.0),
    "claude-opus-5": (5.0, 25.0),
    "claude-opus-4-8": (5.0, 25.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-sonnet-5": (2.0, 10.0),
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-fable-5-2": (8.0, 40.0),
}
# Unknown Claude models are priced at the most expensive known rate so spend
# accounting errs high, never low.
_CONSERVATIVE = (8.0, 40.0)
# Server-side refusal fallback most often lands on Opus 4.8 (cyber category).
_FALLBACK_PRICE = (5.0, 25.0)

_UNSUPPORTED_SCHEMA_KEYS = {
    "maxLength", "minLength", "maximum", "minimum", "exclusiveMaximum", "exclusiveMinimum",
    "maxItems", "pattern", "format", "default", "title", "examples",
}


def sanitize_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Drop JSON-schema keywords some constrained decoders reject.

    Constraints removed here are still enforced: the executor re-validates every
    argument with the original Pydantic model.
    """

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                if k in _UNSUPPORTED_SCHEMA_KEYS:
                    continue
                if k == "minItems" and isinstance(v, int) and v > 1:
                    continue
                out[k] = walk(v)
            if out.get("type") == "object" and "properties" in out:
                out.setdefault("additionalProperties", False)
            return out
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(copy.deepcopy(schema))


def price_for(model: str | None) -> tuple[float, float]:
    base = (model or "").split("/")[-1].removeprefix("anthropic.").split("@")[0]
    if base in _PRICES:
        return _PRICES[base]
    return _CONSERVATIVE if base.startswith("claude") else (0.0, 0.0)


def _cost(model: str | None, tin: int, tout: int) -> float:
    pin, pout = price_for(model)
    return (tin * pin + tout * pout) / 1_000_000


def estimate_input_tokens(req: PlanRequest) -> int:
    """Deliberately high estimate (about 3 characters per token)."""
    chars = len(req.system) + len(json.dumps(req.messages)) + len(json.dumps(req.json_schema))
    return chars // 3 + 500


def _json_instruction(schema: dict[str, Any]) -> str:
    return (
        "\n\nRespond with a single JSON object and nothing else. It must validate against this JSON schema:\n"
        + json.dumps(schema)
    )


class AnthropicProvider:
    """Claude on the Anthropic API with structured outputs and server-side refusal fallback."""

    boundary = "external"

    def __init__(self, model: str = "claude-opus-5-5", effort: str = "high", name: str = "commercial", client: Any = None):
        self.name = name
        self.model = model
        self.effort = effort
        self._client = client

    def worst_case_usd(self, req: PlanRequest) -> float:
        """Upper bound for one call: the requested model plus a server-side fallback attempt."""
        tin = estimate_input_tokens(req)
        primary = _cost(self.model, tin, req.max_tokens)
        fb_in, fb_out = _FALLBACK_PRICE
        return primary + (tin * fb_in + req.max_tokens * fb_out) / 1_000_000

    @property
    def client(self) -> Any:
        if self._client is None:
            try:
                import anthropic
            except ImportError as e:  # pragma: no cover
                raise ProviderError("pip install 'triage-harness[anthropic]'") from e
            self._client = anthropic.Anthropic()
        return self._client

    def complete(self, req: PlanRequest) -> ModelResponse:
        import anthropic

        t0 = time.perf_counter()
        try:
            resp = self.client.beta.messages.create(
                model=self.model,
                max_tokens=req.max_tokens,
                system=req.system,
                messages=req.messages,
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", "schema": sanitize_schema(req.json_schema)},
                },
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except (anthropic.RateLimitError, anthropic.APIConnectionError, anthropic.InternalServerError) as e:
            raise ProviderError(f"{type(e).__name__}: {e}") from e
        except anthropic.APIStatusError as e:
            raise ProviderError(f"HTTP {e.status_code}: {e.message}") from e
        return _from_anthropic(resp, self.name, t0)


class CloudClaudeProvider:
    """Claude served from our own cloud tenancy (Vertex AI or Bedrock).

    Data stays inside the cloud account's region and contractual boundary, and
    spend lands on the existing cloud commit. No server-side fallback parameter
    on these platforms, so refusals fall back through the gateway chain instead.
    """

    boundary = "tenant"

    def __init__(
        self,
        platform: str = "vertex",
        model: str = "claude-opus-5-5",
        effort: str = "high",
        name: str = "cloud",
        structured_outputs: bool = True,
        client: Any = None,
    ):
        self.name = name
        self.platform = platform
        self.model = model if platform != "bedrock" or model.startswith("anthropic.") else f"anthropic.{model}"
        self.effort = effort
        self.structured_outputs = structured_outputs
        self._client = client

    def worst_case_usd(self, req: PlanRequest) -> float:
        return _cost(self.model, estimate_input_tokens(req), req.max_tokens)

    @property
    def client(self) -> Any:
        if self._client is None:
            try:
                import anthropic
            except ImportError as e:  # pragma: no cover
                raise ProviderError("pip install 'triage-harness[vertex]' or '[bedrock]'") from e
            if self.platform == "vertex":
                project = os.environ.get("TRIAGE_GCP_PROJECT")
                if not project:
                    raise ProviderError("TRIAGE_GCP_PROJECT is not set")
                self._client = anthropic.AnthropicVertex(project_id=project, region=os.getenv("TRIAGE_GCP_REGION", "global"))
            elif self.platform == "bedrock":
                self._client = anthropic.AnthropicBedrockMantle(aws_region=os.getenv("AWS_REGION", "us-east-1"))
            else:
                raise ProviderError(f"unknown cloud platform {self.platform}")
        return self._client

    def complete(self, req: PlanRequest) -> ModelResponse:
        import anthropic

        t0 = time.perf_counter()
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": req.max_tokens,
            "messages": req.messages,
        }
        if self.structured_outputs:
            kwargs["system"] = req.system
            kwargs["output_config"] = {
                "effort": self.effort,
                "format": {"type": "json_schema", "schema": sanitize_schema(req.json_schema)},
            }
        else:
            kwargs["system"] = req.system + _json_instruction(sanitize_schema(req.json_schema))
            kwargs["output_config"] = {"effort": self.effort}
        try:
            resp = self.client.messages.create(**kwargs)
        except (anthropic.RateLimitError, anthropic.APIConnectionError, anthropic.InternalServerError) as e:
            raise ProviderError(f"{type(e).__name__}: {e}") from e
        except anthropic.APIStatusError as e:
            raise ProviderError(f"HTTP {e.status_code}: {e.message}") from e
        return _from_anthropic(resp, self.name, t0)


def _from_anthropic(resp: Any, name: str, t0: float) -> ModelResponse:
    refused = resp.stop_reason == "refusal"
    text = "" if refused else next((b.text for b in resp.content if b.type == "text"), "")
    usage = resp.usage
    tin, tout = usage.input_tokens, usage.output_tokens
    # Cache writes bill at 1.25x input and reads at a fraction of it; count reads at
    # 10% (above the real rate) so accounting stays on the high side.
    cache_w = getattr(usage, "cache_creation_input_tokens", 0) or 0
    cache_r = getattr(usage, "cache_read_input_tokens", 0) or 0
    cost = _cost(resp.model, int(tin + 1.25 * cache_w + 0.1 * cache_r), tout)
    # With server-side fallback, top-level usage covers only the final attempt;
    # usage.iterations lists every attempt. Bill each one (refused attempts too,
    # which can only over-count).
    iterations = getattr(usage, "iterations", None) or []
    if iterations:
        tin = sum(getattr(it, "input_tokens", 0) or 0 for it in iterations)
        tout = sum(getattr(it, "output_tokens", 0) or 0 for it in iterations)
        cost = sum(_cost(getattr(it, "model", None) or resp.model, getattr(it, "input_tokens", 0) or 0,
                         getattr(it, "output_tokens", 0) or 0) for it in iterations)
    return ModelResponse(
        text=text,
        provider=name,
        model=resp.model,
        input_tokens=tin,
        output_tokens=tout,
        latency_ms=(time.perf_counter() - t0) * 1000,
        refused=refused,
        stop_reason=resp.stop_reason or "",
        cost_usd=cost,
    )


class VLLMProvider:
    """Open-weight model served by vLLM's OpenAI-compatible HTTP server.

    Uses vLLM's guided decoding (``response_format: json_schema``) so the model
    can only emit tokens that keep the output schema-valid.
    """

    boundary = "internal"

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        name: str = "open",
        timeout: float = 120.0,
        transport: httpx.BaseTransport | None = None,
    ):
        self.name = name
        self.base_url = (base_url or os.getenv("TRIAGE_VLLM_URL", "http://localhost:8000")).rstrip("/")
        self.model = model or os.getenv("TRIAGE_VLLM_MODEL", "Qwen/Qwen3-32B")
        self._http = httpx.Client(timeout=timeout, transport=transport)
        self._api_key = os.getenv("TRIAGE_VLLM_API_KEY")

    def complete(self, req: PlanRequest) -> ModelResponse:
        t0 = time.perf_counter()
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": req.system}, *req.messages],
            "max_tokens": min(req.max_tokens, 8192),
            "temperature": 0,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "plan", "schema": sanitize_schema(req.json_schema), "strict": True},
            },
        }
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        try:
            r = self._http.post(f"{self.base_url}/v1/chat/completions", json=body, headers=headers)
            r.raise_for_status()
        except httpx.HTTPError as e:
            raise ProviderError(f"vLLM request failed: {e}") from e
        data = r.json()
        choice = data["choices"][0]
        usage = data.get("usage") or {}
        return ModelResponse(
            text=choice["message"].get("content") or "",
            provider=self.name,
            model=data.get("model", self.model),
            input_tokens=usage.get("prompt_tokens", 0),
            output_tokens=usage.get("completion_tokens", 0),
            latency_ms=(time.perf_counter() - t0) * 1000,
            stop_reason=choice.get("finish_reason") or "",
        )


class BaselineProvider:
    """Deterministic planner. Each workflow registers a function state -> Plan dict."""

    boundary = "internal"

    def __init__(self, planners: dict[str, Callable[[dict[str, Any]], dict[str, Any]]], name: str = "baseline"):
        self.name = name
        self.model = "rules-v1"
        self.planners = planners

    def complete(self, req: PlanRequest) -> ModelResponse:
        planner = self.planners.get(req.workflow)
        if planner is None:
            raise ProviderError(f"no baseline planner for workflow {req.workflow}")
        return ModelResponse(text=json.dumps(planner(req.context)), provider=self.name, model=self.model)


class ScriptedProvider:
    """Returns plans from a list or a callable(request) -> plan dict."""

    boundary = "internal"

    def __init__(self, script: Iterable[dict[str, Any]] | Callable[[PlanRequest], dict[str, Any]], name: str = "scripted"):
        self.name = name
        self.model = "scripted"
        self._fn = script if callable(script) else None
        self._it = iter(script) if not callable(script) else None
        self.requests: list[PlanRequest] = []

    def complete(self, req: PlanRequest) -> ModelResponse:
        self.requests.append(req)
        if self._fn is not None:
            plan = self._fn(req)
        else:
            try:
                plan = next(self._it)  # type: ignore[arg-type]
            except StopIteration:
                plan = {"reasoning_summary": "script exhausted", "actions": [], "done": True, "final": None}
        return ModelResponse(text=plan if isinstance(plan, str) else json.dumps(plan), provider=self.name, model=self.model)

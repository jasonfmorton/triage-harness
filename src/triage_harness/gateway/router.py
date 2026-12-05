"""Model gateway: one interface, several routes, explicit fallbacks.

Responsibilities that belong here rather than in each workflow:
* route selection (per workflow, overridable per run)
* fallback on provider error, refusal or unparseable output
* redaction of secrets before a prompt leaves our boundary
* one schema-repair retry with the validation error fed back
* token/cost accounting and GenAI tracing
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .. import telemetry
from ..core.actions import Plan
from ..core.guards import redact_secrets
from .base import ModelProvider, ModelResponse, PlanRequest, ProviderError


class GatewayError(RuntimeError):
    pass


class SpendLimitExceeded(GatewayError):
    """The next call could push spend past the hard cap, so it was not made."""


@dataclass
class SpendBudget:
    """Hard dollar cap shared across every call that uses it.

    Before each call the gateway adds that call's *worst-case* cost (estimated
    input plus the full max_tokens of output, plus a possible fallback attempt)
    to what has been spent so far. If that could exceed the limit the call is
    not made. Real spend therefore cannot pass the cap.
    """

    limit_usd: float
    spent_usd: float = 0.0
    calls: int = 0
    blocked: int = 0

    @property
    def remaining_usd(self) -> float:
        return round(self.limit_usd - self.spent_usd, 4)


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    fallbacks: int = 0
    repairs: int = 0
    refusals: int = 0
    by_provider: dict[str, int] = field(default_factory=dict)

    def add(self, r: ModelResponse) -> None:
        self.calls += 1
        self.input_tokens += r.input_tokens
        self.output_tokens += r.output_tokens
        self.cost_usd += r.cost_usd
        self.by_provider[r.provider] = self.by_provider.get(r.provider, 0) + 1


class Gateway:
    def __init__(self, providers: dict[str, ModelProvider], chains: dict[str, list[str]], default_route: str,
                 budget: SpendBudget | None = None):
        self.budget = budget
        self.providers = providers
        self.chains = chains  # route name -> ordered provider names
        self.default_route = default_route
        for route, chain in chains.items():
            missing = [p for p in chain if p not in providers]
            if missing:
                raise GatewayError(f"route {route} references unknown providers {missing}")

    def plan(self, req: PlanRequest, route: str | None, usage: Usage) -> tuple[Plan, ModelResponse]:
        route = route or self.default_route
        chain = self.chains.get(route) or ([route] if route in self.providers else None)
        if not chain:
            raise GatewayError(f"unknown route {route}")
        errors: list[str] = []
        for i, name in enumerate(chain):
            provider = self.providers[name]
            if i > 0:
                usage.fallbacks += 1
            try:
                return self._call_with_repair(provider, req, usage)
            except (ProviderError, _BadOutput) as e:
                errors.append(f"{name}: {e}")
                continue
        raise GatewayError("all providers failed: " + " | ".join(errors))

    def _call_with_repair(self, provider: ModelProvider, req: PlanRequest, usage: Usage) -> tuple[Plan, ModelResponse]:
        outbound = self._prepare(provider, req)
        resp = self._call(provider, outbound, usage)
        if resp.refused:
            usage.refusals += 1
            raise _BadOutput(f"refused ({resp.stop_reason})")
        try:
            return _parse_plan(resp.text), resp
        except (ValueError, ValidationError) as e:
            usage.repairs += 1
            repair = PlanRequest(
                workflow=outbound.workflow,
                system=outbound.system,
                messages=[
                    *outbound.messages,
                    {"role": "assistant", "content": resp.text[:4000] or "(empty)"},
                    {
                        "role": "user",
                        "content": f"That output was rejected by the schema validator: {str(e)[:800]}. "
                        "Return a corrected JSON object only.",
                    },
                ],
                json_schema=outbound.json_schema,
                max_tokens=outbound.max_tokens,
                context=outbound.context,
            )
            resp2 = self._call(provider, repair, usage)
            try:
                return _parse_plan(resp2.text), resp2
            except (ValueError, ValidationError) as e2:
                raise _BadOutput(f"invalid plan after repair: {str(e2)[:300]}") from e2

    def _prepare(self, provider: ModelProvider, req: PlanRequest) -> PlanRequest:
        if getattr(provider, "boundary", "external") == "internal":
            return req
        return PlanRequest(
            workflow=req.workflow,
            system=req.system,
            messages=[{"role": m["role"], "content": redact_secrets(m["content"])} for m in req.messages],
            json_schema=req.json_schema,
            max_tokens=req.max_tokens,
            context=req.context,
        )

    def _call(self, provider: ModelProvider, req: PlanRequest, usage: Usage) -> ModelResponse:
        attrs = {
            "gen_ai.operation.name": "chat",
            "gen_ai.provider.name": provider.name,
            "gen_ai.request.model": provider.model,
            "gen_ai.request.max_tokens": req.max_tokens,
            "triage.workflow": req.workflow,
            "triage.boundary": getattr(provider, "boundary", "external"),
        }
        if self.budget is not None:
            worst = getattr(provider, "worst_case_usd", lambda r: 0.0)(req)
            if self.budget.spent_usd + worst > self.budget.limit_usd:
                self.budget.blocked += 1
                raise SpendLimitExceeded(
                    f"spend cap ${self.budget.limit_usd:.2f}: spent ${self.budget.spent_usd:.2f}, "
                    f"next call could cost up to ${worst:.2f}"
                )
        with telemetry.span(f"chat {provider.model}", **attrs) as sp:
            if telemetry.record_content():
                sp.set_attribute("gen_ai.input.messages", json.dumps(req.messages)[:20000])
            resp = provider.complete(req)
            sp.set_attribute("gen_ai.response.model", resp.model)
            sp.set_attribute("gen_ai.usage.input_tokens", resp.input_tokens)
            sp.set_attribute("gen_ai.usage.output_tokens", resp.output_tokens)
            sp.set_attribute("gen_ai.response.finish_reasons", resp.stop_reason or "stop")
            sp.set_attribute("triage.cost_usd", round(resp.cost_usd, 6))
            if telemetry.record_content():
                sp.set_attribute("gen_ai.output.messages", resp.text[:20000])
        usage.add(resp)
        if self.budget is not None:
            self.budget.spent_usd += resp.cost_usd
            self.budget.calls += 1
        return resp


class _BadOutput(Exception):
    pass


def _parse_plan(text: str) -> Plan:
    text = (text or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("{"):]
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < 0:
        raise ValueError("no JSON object in model output")
    return Plan.model_validate(json.loads(text[start : end + 1]))


# ---------------------------------------------------------------------------
def build_gateway(config_path: str | Path | None = None, baseline_planners: dict[str, Any] | None = None,
                  budget: SpendBudget | None = None) -> Gateway:
    """Build a gateway from config/models.yaml (see that file for the schema)."""
    from .providers import AnthropicProvider, BaselineProvider, CloudClaudeProvider, VLLMProvider

    path = Path(config_path or os.getenv("TRIAGE_MODELS_CONFIG", Path(__file__).resolve().parents[3] / "config" / "models.yaml"))
    cfg = yaml.safe_load(path.read_text())
    providers: dict[str, ModelProvider] = {}
    for name, p in cfg["providers"].items():
        kind = p["kind"]
        if kind == "anthropic":
            providers[name] = AnthropicProvider(model=p.get("model", "claude-opus-5-5"), effort=p.get("effort", "high"), name=name)
        elif kind == "cloud":
            providers[name] = CloudClaudeProvider(
                platform=p.get("platform", "vertex"),
                model=p.get("model", "claude-opus-5-5"),
                effort=p.get("effort", "high"),
                structured_outputs=p.get("structured_outputs", True),
                name=name,
            )
        elif kind == "vllm":
            providers[name] = VLLMProvider(base_url=p.get("base_url"), model=p.get("model"), name=name)
        elif kind == "baseline":
            providers[name] = BaselineProvider(baseline_planners or {}, name=name)
        else:
            raise GatewayError(f"unknown provider kind {kind}")
    return Gateway(providers, cfg.get("routes", {}), cfg.get("default_route", "baseline"), budget=budget)

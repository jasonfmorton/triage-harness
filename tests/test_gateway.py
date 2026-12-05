import json
from types import SimpleNamespace

import httpx
import pytest

from triage_harness.gateway.base import PlanRequest, ProviderError
from triage_harness.gateway.providers import (
    AnthropicProvider,
    CloudClaudeProvider,
    ScriptedProvider,
    VLLMProvider,
    sanitize_schema,
)
from triage_harness.gateway.router import Gateway, GatewayError, Usage

PLAN = {"reasoning_summary": "", "actions": [], "done": True, "final": {"x": 1}}
REQ = PlanRequest(workflow="triage", system="sys", messages=[{"role": "user", "content": "password=hunter2 go"}],
                  json_schema={"type": "object", "properties": {"a": {"type": "string", "maxLength": 3}}})


class FakeMessages:
    def __init__(self, stop="end_turn", text=None):
        self.calls, self.stop, self.text = [], stop, json.dumps(PLAN) if text is None else text

    def create(self, **kw):
        self.calls.append(kw)
        return SimpleNamespace(stop_reason=self.stop, model=kw["model"], content=[SimpleNamespace(type="text", text=self.text)],
                               usage=SimpleNamespace(input_tokens=1000, output_tokens=200))


def fake_client(**kw):
    m = FakeMessages(**kw)
    return SimpleNamespace(messages=m, beta=SimpleNamespace(messages=m)), m


def test_anthropic_request_shape():
    client, m = fake_client()
    r = AnthropicProvider(client=client).complete(REQ)
    kw = m.calls[0]
    assert kw["model"] == "claude-opus-5-5"
    assert kw["output_config"]["format"]["type"] == "json_schema"
    assert "maxLength" not in json.dumps(kw["output_config"]["format"]["schema"])
    assert kw["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in kw["betas"]
    assert "thinking" not in kw and "temperature" not in kw
    assert r.cost_usd == pytest.approx((1000 * 4 + 200 * 20) / 1e6)


def test_refusal_falls_back_to_next_provider():
    c1, _ = fake_client(stop="refusal", text="")
    c2, m2 = fake_client()
    gw = Gateway({"commercial": AnthropicProvider(client=c1), "cloud": CloudClaudeProvider(client=c2)},
                 {"commercial": ["commercial", "cloud"]}, "commercial")
    u = Usage()
    plan, resp = gw.plan(REQ, "commercial", u)
    assert resp.provider == "cloud" and u.refusals == 1 and u.fallbacks == 1
    assert "fallbacks" not in m2.calls[0]  # not supported on cloud platforms


def test_external_prompts_are_redacted():
    c, m = fake_client()
    Gateway({"commercial": AnthropicProvider(client=c)}, {}, "commercial").plan(REQ, "commercial", Usage())
    assert "hunter2" not in json.dumps(m.calls[0]["messages"])


def test_cloud_bedrock_model_prefix_and_json_mode():
    c, m = fake_client()
    p = CloudClaudeProvider(platform="bedrock", structured_outputs=False, client=c)
    p.complete(REQ)
    assert m.calls[0]["model"] == "anthropic.claude-opus-5-5"
    assert "format" not in m.calls[0]["output_config"] and "JSON schema" in m.calls[0]["system"]


def test_vllm_guided_json():
    seen = {}

    def handler(request: httpx.Request):
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"model": "qwen", "choices": [{"message": {"content": json.dumps(PLAN)}, "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 10, "completion_tokens": 5}})

    p = VLLMProvider(base_url="http://vllm:8000", model="qwen", transport=httpx.MockTransport(handler))
    gw = Gateway({"open": p}, {"open": ["open"]}, "open")
    plan, resp = gw.plan(REQ, "open", Usage())
    assert seen["body"]["response_format"]["type"] == "json_schema"
    assert seen["body"]["messages"][0]["role"] == "system"
    assert "hunter2" in json.dumps(seen["body"])  # internal boundary: no redaction needed
    assert resp.input_tokens == 10


def test_vllm_http_error_is_provider_error():
    p = VLLMProvider(base_url="http://vllm", transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    with pytest.raises(ProviderError):
        p.complete(REQ)


def test_schema_repair_then_give_up():
    sp = ScriptedProvider(["not json", json.dumps(PLAN)])
    plan, _ = Gateway({"s": sp}, {}, "s").plan(REQ, "s", u := Usage())
    assert plan.done and u.repairs == 1
    with pytest.raises(GatewayError):
        Gateway({"s": ScriptedProvider(["{", "{"])}, {}, "s").plan(REQ, "s", Usage())


def test_sanitize_keeps_structure():
    s = sanitize_schema({"type": "object", "properties": {"a": {"type": "string", "pattern": "x", "title": "A"}}})
    assert s == {"type": "object", "properties": {"a": {"type": "string"}}, "additionalProperties": False}


def test_plan_schema_is_closed_union(platform):
    schema = platform.registry.plan_schema(["asset.lookup", "siem.search"])
    variants = schema["properties"]["actions"]["items"]["anyOf"]
    assert sorted(v["properties"]["tool"]["enum"][0] for v in variants) == ["asset.lookup", "siem.search"]
    assert all(v["additionalProperties"] is False for v in variants)


# ---------------------------------------------------------------- spend cap
from triage_harness.gateway.router import SpendBudget, SpendLimitExceeded  # noqa: E402


def test_spend_cap_blocks_before_exceeding():
    c, m = fake_client()  # each call reports 1000 in / 200 out = $0.008 at Opus 5.5 rates
    budget = SpendBudget(limit_usd=1.0)
    gw = Gateway({"commercial": AnthropicProvider(client=c)}, {}, "commercial", budget=budget)
    calls = 0
    with pytest.raises(SpendLimitExceeded):
        while True:
            gw.plan(REQ, "commercial", Usage())
            calls += 1
    # A call is made only if spent + its worst case (~$0.72 here: 16k output tokens at
    # Opus 5.5 plus a possible fallback attempt) stays within the cap.
    worst = AnthropicProvider(client=c).worst_case_usd(REQ)
    assert calls == len(m.calls) > 0
    assert budget.spent_usd <= budget.limit_usd < budget.spent_usd + worst
    assert budget.blocked == 1


def test_iterations_billed_per_attempt():
    from triage_harness.gateway.providers import _from_anthropic

    it = [SimpleNamespace(type="message", model="claude-opus-5-5", input_tokens=1000, output_tokens=0),
          SimpleNamespace(type="fallback_message", model="claude-opus-4-8", input_tokens=1000, output_tokens=500)]
    resp = SimpleNamespace(stop_reason="end_turn", model="claude-opus-4-8", content=[SimpleNamespace(type="text", text="{}")],
                           usage=SimpleNamespace(input_tokens=1000, output_tokens=500, iterations=it))
    r = _from_anthropic(resp, "commercial", 0.0)
    assert r.cost_usd == pytest.approx((1000 * 4 + 1000 * 5 + 500 * 25) / 1e6)


def test_unknown_claude_model_priced_high():
    from triage_harness.gateway.providers import price_for

    assert price_for("claude-something-new") == (8.0, 40.0)
    assert price_for("anthropic.claude-opus-5-5") == (4.0, 20.0)
    assert price_for("Qwen/Qwen3-32B") == (0.0, 0.0)


def test_eval_runner_stops_at_cap(tmp_path, monkeypatch):
    from triage_harness.evals import runner

    c, m = fake_client(text=json.dumps({"reasoning_summary": "", "actions": [], "done": False, "final": None}))
    real_build = runner.build_platform

    def build(**kw):
        p = real_build(**kw)
        p.gateway.providers["commercial"]._client = c
        return p

    monkeypatch.setattr(runner, "build_platform", build)
    rep = runner.run_suite("commercial", tmp_path, max_cost_usd=1.0)
    s = rep["summary"]
    assert s["total_cost_usd"] <= 1.0 and s["cases_skipped_for_budget"]
    assert not rep["gate"]["passed"]

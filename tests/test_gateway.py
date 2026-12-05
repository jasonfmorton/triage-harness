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

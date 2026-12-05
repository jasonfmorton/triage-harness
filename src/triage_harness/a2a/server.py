"""Agent2Agent (A2A) endpoint so other agents can call the platform's workflows.

Implements the JSON-RPC binding of A2A for ``message/send`` and ``tasks/get``
and publishes an Agent Card at ``/.well-known/agent-card.json``.

Trust model (ADR-0007):
* Callers authenticate with a bearer token; tokens are stored as SHA-256
  hashes in ``TRIAGE_A2A_TOKENS="name:sha256hex,..."``.
* Every caller runs as ``a2a:<name>`` with the ``peer-agent`` role: it can
  read and write reports, it can never trigger containment.
* Inputs are typed skill parameters (alert ID, technique ID, run ID), not
  free text handed to the model. A text part is accepted only if it parses to
  one of those, so another agent cannot inject instructions through us.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import uuid
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ..core.policy import Principal
from ..platform import Platform, build_platform

PROTOCOL_VERSION = "0.3.0"
MAX_BODY = 64 * 1024

SKILLS = {
    "triage_alert": {
        "workflow": "triage",
        "name": "Triage a SIEM alert",
        "description": "Investigate an alert and return a verdict, severity, ATT&CK mapping and cited evidence.",
        "tags": ["soc", "triage", "investigation"],
        "examples": ['{"skill": "triage_alert", "input": {"alert_id": "ALERT-1001"}}', "triage ALERT-1001"],
        "text": re.compile(r"\b(ALERT-\d{3,6})\b"),
        "key": "alert_id",
    },
    "draft_detection": {
        "workflow": "detection",
        "name": "Draft and test a Sigma detection",
        "description": "Write a Sigma rule for an ATT&CK technique, test it against attack telemetry, save a reviewed draft.",
        "tags": ["detection-engineering", "sigma"],
        "examples": ['{"skill": "draft_detection", "input": {"technique_id": "T1053.005"}}'],
        "text": re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b"),
        "key": "technique_id",
    },
    "advsim_report": {
        "workflow": "advsim",
        "name": "Adversary simulation coverage report",
        "description": "Summarise an emulation run: detection rate, missed techniques, prioritised gaps.",
        "tags": ["purple-team", "reporting"],
        "examples": ['{"skill": "advsim_report", "input": {"run_id": "RUN-2026-11"}}'],
        "text": re.compile(r"\b(RUN-[0-9A-Za-z-]{1,32})\b"),
        "key": "run_id",
    },
}


def load_tokens(spec: str | None = None) -> dict[str, str]:
    spec = spec if spec is not None else os.getenv("TRIAGE_A2A_TOKENS", "")
    out = {}
    for item in filter(None, (s.strip() for s in spec.split(","))):
        name, _, digest = item.partition(":")
        out[digest.lower()] = name
    return out


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def agent_card(base_url: str) -> dict[str, Any]:
    return {
        "protocolVersion": PROTOCOL_VERSION,
        "name": "triage-harness",
        "description": "Agentic SOC: alert triage, detection engineering and adversary-simulation reporting. "
                       "Model plans; deterministic executor authorizes and acts.",
        "url": f"{base_url.rstrip('/')}/a2a",
        "preferredTransport": "JSONRPC",
        "version": "0.1.0",
        "capabilities": {"streaming": False, "pushNotifications": False},
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json"],
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        "security": [{"bearer": []}],
        "skills": [
            {"id": sid, "name": s["name"], "description": s["description"], "tags": s["tags"], "examples": s["examples"]}
            for sid, s in SKILLS.items()
        ],
    }


def _rpc_error(id_: Any, code: int, message: str, status: int = 200) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}, status_code=status)


def _parse_request(message: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    parts = message.get("parts") or []
    for p in parts:
        if p.get("kind") == "data" and isinstance(p.get("data"), dict):
            skill = p["data"].get("skill")
            if skill in SKILLS and isinstance(p["data"].get("input"), dict):
                return skill, p["data"]["input"]
    for p in parts:
        if p.get("kind") == "text":
            text = str(p.get("text", ""))[:2000]
            for sid, s in SKILLS.items():
                m = s["text"].search(text)
                if m:
                    return sid, {s["key"]: m.group(1)}
    raise ValueError("no recognised skill invocation; send a data part {skill, input} or a text part naming an ID")


def create_app(platform: Platform | None = None, tokens: dict[str, str] | None = None, route: str | None = None) -> Starlette:
    platform = platform or build_platform()
    tokens = tokens if tokens is not None else load_tokens()
    tasks: dict[str, dict[str, Any]] = {}

    async def card(request: Request) -> JSONResponse:
        return JSONResponse(agent_card(str(request.base_url)))

    def authenticate(request: Request) -> Principal | None:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return None
        digest = hash_token(auth[7:].strip())
        for known, name in tokens.items():
            if hmac.compare_digest(known, digest):
                return Principal(id=f"a2a:{name}", roles=["peer-agent"])
        return None

    async def rpc(request: Request) -> JSONResponse:
        principal = authenticate(request)
        if principal is None:
            return _rpc_error(None, -32001, "unauthenticated", status=401)
        body = await request.body()
        if len(body) > MAX_BODY:
            return _rpc_error(None, -32600, "request too large", status=413)
        try:
            req = await request.json()
        except Exception:
            return _rpc_error(None, -32700, "parse error")
        id_, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if req.get("jsonrpc") != "2.0":
            return _rpc_error(id_, -32600, "invalid request")

        if method == "tasks/get":
            task = tasks.get(str(params.get("id")))
            if not task or task["metadata"]["caller"] != principal.id:
                return _rpc_error(id_, -32001, "task not found")
            return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": task})

        if method != "message/send":
            return _rpc_error(id_, -32601, f"method not found: {method}")

        message = params.get("message") or {}
        try:
            skill, inp = _parse_request(message)
        except ValueError as e:
            return _rpc_error(id_, -32602, str(e))
        wf = SKILLS[skill]["workflow"]
        task_id = f"task-{uuid.uuid4().hex[:12]}"
        context_id = message.get("contextId") or f"ctx-{uuid.uuid4().hex[:8]}"
        try:
            result = platform.harness.run(wf, inp, principal, route=route)
        except Exception as e:  # validation errors on typed input
            return _rpc_error(id_, -32602, f"invalid input for {skill}: {str(e)[:300]}")
        state = {"completed": "completed", "incomplete": "failed", "error": "failed"}[result.status]
        task = {
            "kind": "task",
            "id": task_id,
            "contextId": context_id,
            "status": {"state": state, "message": {"role": "agent", "kind": "message", "messageId": uuid.uuid4().hex,
                                                    "parts": [{"kind": "text", "text": result.error or f"{wf} {result.status}"}]}},
            "artifacts": [{"artifactId": f"art-{uuid.uuid4().hex[:8]}", "name": f"{skill}-result",
                           "parts": [{"kind": "data", "data": result.output or {}}]}] if result.output else [],
            "metadata": {"caller": principal.id, "run_id": result.run_id, "route": result.route,
                         "pending_approvals": [{"tool": a.tool, "args": a.args} for a in result.pending_approvals],
                         "denied": [{"tool": a.tool, "reason": a.reason} for a in result.actions if a.status.value == "denied"]},
        }
        tasks[task_id] = task
        return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": task})

    return Starlette(routes=[
        Route("/.well-known/agent-card.json", card, methods=["GET"]),
        Route("/a2a", rpc, methods=["POST"]),
    ])

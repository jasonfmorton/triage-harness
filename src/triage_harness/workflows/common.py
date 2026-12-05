from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_id: str = Field(description="action_id of the observation that supports this finding")
    finding: str


def ok_obs(context: dict[str, Any], tool: str) -> list[dict[str, Any]]:
    return [o for o in context.get("observations", []) if o["tool"] == tool and o["status"] == "ok"]


def last_output(context: dict[str, Any], tool: str) -> Any:
    obs = ok_obs(context, tool)
    return obs[-1]["output"] if obs else None


def act(tool: str, rationale: str, **args: Any) -> dict[str, Any]:
    return {"tool": tool, "args": args, "rationale": rationale}


def plan(actions: list[dict[str, Any]] | None = None, *, summary: str = "", final: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"reasoning_summary": summary, "actions": actions or [], "done": final is not None, "final": final}


def cite_ok(evidence: list[Evidence], ctx) -> list[str]:
    ok_ids = {r.action_id for r in ctx.results if r.status.value == "ok"}
    bad = [e.action_id for e in evidence if e.action_id not in ok_ids]
    return [f"evidence cites action_id(s) that do not exist or did not succeed: {bad}"] if bad else []

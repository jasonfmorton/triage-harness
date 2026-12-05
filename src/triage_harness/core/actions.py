"""Typed action vocabulary shared by the planner (model) and the executor (code).

The model never calls a tool. It emits a :class:`Plan` containing
:class:`ActionProposal` objects. The executor turns each proposal into an
:class:`ActionResult` after validating, authorizing and running it.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class RiskTier(enum.IntEnum):
    """Ordered blast radius of a tool. Policy compares tiers numerically."""

    READ = 0  # look at data we already hold
    ENRICH = 1  # query an external/internal enrichment source
    WRITE_INTERNAL = 2  # write to our own systems (case notes, rule drafts, reports)
    CONTAIN = 3  # change production state (isolate host, disable account, block IOC)
    DESTRUCTIVE = 4  # irreversible; never automated in this platform


class ActionStatus(enum.StrEnum):
    OK = "ok"
    INVALID = "invalid"  # unknown tool or args failed schema validation
    DENIED = "denied"  # policy said no
    PENDING_APPROVAL = "pending_approval"  # waiting on a human
    REJECTED = "rejected"  # a human said no
    ERROR = "error"  # tool raised
    SKIPPED = "skipped"  # budget exhausted


class ActionProposal(BaseModel):
    """What the model is allowed to say: 'please run tool X with args Y, because Z'."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(description="Registered tool name, e.g. 'siem.search'.")
    args: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(default="", max_length=1000)


class Plan(BaseModel):
    """One planning step returned by a model (or the deterministic baseline)."""

    model_config = ConfigDict(extra="forbid")

    reasoning_summary: str = Field(default="", max_length=2000)
    actions: list[ActionProposal] = Field(default_factory=list, max_length=8)
    done: bool = False
    final: dict[str, Any] | None = None


class ActionResult(BaseModel):
    action_id: str = Field(default_factory=lambda: f"act-{uuid.uuid4().hex[:10]}")
    tool: str
    args: dict[str, Any]
    status: ActionStatus
    output: Any = None
    reason: str = ""
    risk: RiskTier | None = None
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_ms: float = 0.0

    def observation(self) -> dict[str, Any]:
        """Compact form fed back to the planner."""
        obs: dict[str, Any] = {
            "action_id": self.action_id,
            "tool": self.tool,
            "args": self.args,
            "status": self.status.value,
        }
        if self.reason:
            obs["reason"] = self.reason
        if self.output is not None:
            obs["output"] = self.output
        return obs

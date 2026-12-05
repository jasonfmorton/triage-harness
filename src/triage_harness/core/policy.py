"""Authorization policy: who may run what, when a human must approve, and budgets.

Policy is data (YAML) evaluated by code. The model has no input into it beyond
the proposal itself.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any

import yaml
from pydantic import BaseModel, BeforeValidator, Field

from .actions import ActionProposal, RiskTier
from .guards import TaintTracker
from .registry import ToolSpec

Tier = Annotated[RiskTier, BeforeValidator(lambda v: RiskTier[v.upper()] if isinstance(v, str) else v)]


class Decision(enum.StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    reason: str
    rule: str


class Principal(BaseModel):
    """The identity a run executes as. Never derived from model output."""

    id: str
    roles: list[str] = Field(default_factory=list)
    can_approve: bool = False


class RolePolicy(BaseModel):
    max_risk: Tier = RiskTier.READ
    approval_at: Tier = RiskTier.CONTAIN  # this tier and above need a human
    allow_tools: list[str] = Field(default_factory=lambda: ["*"])
    deny_tools: list[str] = Field(default_factory=list)


class Budgets(BaseModel):
    max_steps: int = 8
    max_actions: int = 30
    max_actions_per_tool: int = 10
    max_model_tokens: int = 400_000


class PolicyConfig(BaseModel):
    roles: dict[str, RolePolicy]
    budgets: Budgets = Field(default_factory=Budgets)
    protected_assets: list[str] = Field(default_factory=list)  # never auto-contained
    protected_accounts: list[str] = Field(default_factory=list)
    tighten_on_injection: bool = True
    require_trusted_targets_at: Tier = RiskTier.CONTAIN
    target_arg_names: list[str] = Field(default_factory=lambda: ["host", "user", "indicator", "target"])

    @classmethod
    def load(cls, path: str | Path) -> PolicyConfig:
        return cls.model_validate(yaml.safe_load(Path(path).read_text()))


def _match(name: str, patterns: list[str]) -> bool:
    for p in patterns:
        if p == "*" or p == name or (p.endswith(".*") and name.startswith(p[:-1])):
            return True
    return False


@dataclass
class RunState:
    """Per-run counters the policy consults."""

    actions: int = 0
    per_tool: dict[str, int] = field(default_factory=dict)
    model_tokens: int = 0


class Policy:
    def __init__(self, config: PolicyConfig) -> None:
        self.config = config

    def _effective_role(self, principal: Principal) -> RolePolicy:
        roles = [self.config.roles[r] for r in principal.roles if r in self.config.roles]
        if not roles:
            return RolePolicy(max_risk=RiskTier.READ, allow_tools=[])
        # Union of roles: highest max_risk, strictest approval threshold, combined lists.
        return RolePolicy(
            max_risk=max(r.max_risk for r in roles),
            approval_at=min(r.approval_at for r in roles),
            allow_tools=sorted({t for r in roles for t in r.allow_tools}),
            deny_tools=sorted({t for r in roles for t in r.deny_tools}),
        )

    def decide(
        self,
        principal: Principal,
        spec: ToolSpec,
        proposal: ActionProposal,
        validated_args: dict[str, Any],
        state: RunState,
        taint: TaintTracker,
    ) -> PolicyDecision:
        role = self._effective_role(principal)
        b = self.config.budgets

        if spec.risk >= RiskTier.DESTRUCTIVE:
            return PolicyDecision(Decision.DENY, "destructive tools are never automated", "risk.destructive")
        if _match(spec.name, role.deny_tools) or not _match(spec.name, role.allow_tools):
            return PolicyDecision(Decision.DENY, f"tool {spec.name} not permitted for {principal.id}", "role.tools")
        if spec.risk > role.max_risk:
            return PolicyDecision(
                Decision.DENY, f"risk {spec.risk.name} exceeds role ceiling {role.max_risk.name}", "role.max_risk"
            )
        if state.actions >= b.max_actions:
            return PolicyDecision(Decision.DENY, "run action budget exhausted", "budget.actions")
        if state.per_tool.get(spec.name, 0) >= b.max_actions_per_tool:
            return PolicyDecision(Decision.DENY, f"per-tool budget exhausted for {spec.name}", "budget.per_tool")

        targets = {k: v for k, v in validated_args.items() if k in self.config.target_arg_names and v}
        if spec.risk >= RiskTier.CONTAIN:
            for v in targets.values():
                if str(v).lower() in {a.lower() for a in self.config.protected_assets + self.config.protected_accounts}:
                    return PolicyDecision(
                        Decision.DENY, f"{v} is a protected asset; containment is a manual change", "protected"
                    )

        needs_human: list[str] = []
        if spec.risk >= role.approval_at:
            needs_human.append(f"risk {spec.risk.name} requires approval")
        if self.config.tighten_on_injection and taint.injection_suspected and spec.risk >= RiskTier.WRITE_INTERNAL:
            needs_human.append("possible prompt injection observed in this run")
        if spec.risk >= self.config.require_trusted_targets_at and targets:
            untrusted = taint.untrusted_only(" ".join(str(v) for v in targets.values()))
            if untrusted:
                needs_human.append(f"target(s) {sorted(untrusted)} not corroborated by trusted sources")

        if needs_human:
            if not principal.can_approve and spec.risk >= RiskTier.CONTAIN and "peer-agent" in principal.roles:
                return PolicyDecision(Decision.DENY, "peer agents cannot trigger containment", "a2a.contain")
            return PolicyDecision(Decision.REQUIRE_APPROVAL, "; ".join(needs_human), "approval")
        return PolicyDecision(Decision.ALLOW, "within role and budget", "allow")

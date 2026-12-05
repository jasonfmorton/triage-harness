"""Wire the pieces together. One function, so CLI, MCP, A2A, tests and evals all
build exactly the same platform."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .core.approvals import ApprovalProvider
from .core.audit import AuditLog
from .core.executor import Executor
from .core.loop import Harness, Workflow
from .core.policy import Policy, PolicyConfig, Principal
from .core.registry import ToolRegistry
from .gateway.router import Gateway, SpendBudget, build_gateway
from .tools.soc import World, register_soc_tools
from .workflows import advsim, detection, triage

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "config"


@dataclass
class Platform:
    world: World
    registry: ToolRegistry
    policy: Policy
    executor: Executor
    gateway: Gateway
    harness: Harness
    workflows: dict[str, Workflow]

    def principal(self, id: str = "analyst:local", roles: list[str] | None = None, can_approve: bool = False) -> Principal:
        return Principal(id=id, roles=roles or ["analyst"], can_approve=can_approve)


def build_platform(
    *,
    gateway: Gateway | None = None,
    approvals: ApprovalProvider | None = None,
    audit_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    models_path: str | Path | None = None,
    world: World | None = None,
    budget: SpendBudget | None = None,
) -> Platform:
    world = world or World()
    registry = ToolRegistry()
    register_soc_tools(registry, world)
    workflows = {wf.name: wf for wf in (triage.build(world), detection.build(world), advsim.build(world))}
    policy = Policy(PolicyConfig.load(policy_path or os.getenv("TRIAGE_POLICY", CONFIG / "policy.yaml")))
    audit = AuditLog(audit_path or os.getenv("TRIAGE_AUDIT_LOG") or None)
    executor = Executor(registry, policy, audit=audit, approvals=approvals)
    gw = gateway or build_gateway(models_path, baseline_planners={n: wf.baseline for n, wf in workflows.items()}, budget=budget)
    return Platform(world, registry, policy, executor, gw, Harness(gw, executor, workflows), workflows)

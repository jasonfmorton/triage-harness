"""Deterministic executor: validate -> authorize -> (approve) -> run -> record.

This is the only component that touches tools. Everything it does is logged to
the hash-chained audit log and traced.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from pydantic import ValidationError

from .. import telemetry
from .actions import ActionProposal, ActionResult, ActionStatus
from .approvals import ApprovalOutcome, ApprovalProvider, ApprovalRequest, QueueApprovals
from .audit import AuditLog
from .guards import TaintTracker
from .policy import Decision, Policy, Principal, RunState
from .registry import ToolRegistry


@dataclass
class ExecutionContext:
    run_id: str
    principal: Principal
    allowed_tools: list[str]
    state: RunState = field(default_factory=RunState)
    taint: TaintTracker = field(default_factory=TaintTracker)
    results: list[ActionResult] = field(default_factory=list)


class Executor:
    def __init__(
        self,
        registry: ToolRegistry,
        policy: Policy,
        audit: AuditLog | None = None,
        approvals: ApprovalProvider | None = None,
    ) -> None:
        self.registry = registry
        self.policy = policy
        self.audit = audit or AuditLog()
        self.approvals = approvals or QueueApprovals()

    def execute(self, proposal: ActionProposal, ctx: ExecutionContext) -> ActionResult:
        with telemetry.span("triage.tool.execute", **{"triage.tool.name": proposal.tool, "triage.run_id": ctx.run_id}) as sp:
            result = self._execute(proposal, ctx)
            sp.set_attribute("triage.tool.status", result.status.value)
            if result.risk is not None:
                sp.set_attribute("triage.tool.risk", result.risk.name)
            if result.reason:
                sp.set_attribute("triage.tool.reason", result.reason[:300])
        ctx.results.append(result)
        self.audit.append(
            "action",
            run_id=ctx.run_id,
            principal=ctx.principal.id,
            tool=result.tool,
            args=result.args,
            status=result.status.value,
            reason=result.reason,
            risk=result.risk.name if result.risk is not None else None,
            action_id=result.action_id,
        )
        return result

    # ------------------------------------------------------------------------
    def _execute(self, proposal: ActionProposal, ctx: ExecutionContext) -> ActionResult:
        spec = self.registry.get(proposal.tool)
        if spec is None or proposal.tool not in ctx.allowed_tools:
            return ActionResult(
                tool=proposal.tool,
                args=proposal.args,
                status=ActionStatus.INVALID,
                reason=f"unknown or out-of-scope tool '{proposal.tool}'",
            )
        try:
            args = spec.args_model.model_validate(proposal.args)
        except ValidationError as e:
            return ActionResult(
                tool=spec.name,
                args=proposal.args,
                status=ActionStatus.INVALID,
                risk=spec.risk,
                reason="argument validation failed: " + "; ".join(
                    f"{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in e.errors()
                ),
            )
        arg_dict = args.model_dump(mode="json")

        with telemetry.span("triage.policy.decide", **{"triage.tool.name": spec.name}) as sp:
            decision = self.policy.decide(ctx.principal, spec, proposal, arg_dict, ctx.state, ctx.taint)
            sp.set_attribute("triage.policy.decision", decision.decision.value)
            sp.set_attribute("triage.policy.rule", decision.rule)

        if decision.decision is Decision.DENY:
            return ActionResult(tool=spec.name, args=arg_dict, status=ActionStatus.DENIED, risk=spec.risk, reason=decision.reason)

        if decision.decision is Decision.REQUIRE_APPROVAL:
            outcome = self.approvals.request(
                ApprovalRequest(
                    tool=spec.name, args=arg_dict, reason=decision.reason, run_id=ctx.run_id, requested_by=ctx.principal.id
                )
            )
            self.audit.append("approval", run_id=ctx.run_id, tool=spec.name, args=arg_dict, outcome=outcome.value, reason=decision.reason)
            if outcome is ApprovalOutcome.PENDING:
                return ActionResult(
                    tool=spec.name, args=arg_dict, status=ActionStatus.PENDING_APPROVAL, risk=spec.risk, reason=decision.reason
                )
            if outcome is ApprovalOutcome.REJECTED:
                return ActionResult(tool=spec.name, args=arg_dict, status=ActionStatus.REJECTED, risk=spec.risk, reason="analyst rejected")

        ctx.state.actions += 1
        ctx.state.per_tool[spec.name] = ctx.state.per_tool.get(spec.name, 0) + 1
        t0 = time.perf_counter()
        try:
            output = spec.handler(args)
        except Exception as e:  # tool failures are data, not crashes
            return ActionResult(
                tool=spec.name, args=arg_dict, status=ActionStatus.ERROR, risk=spec.risk, reason=f"{type(e).__name__}: {e}"[:500],
                duration_ms=(time.perf_counter() - t0) * 1000,
            )
        duration = (time.perf_counter() - t0) * 1000
        if hasattr(output, "model_dump"):
            output = output.model_dump(mode="json")
        ctx.taint.observe(output, trusted=not spec.returns_untrusted, source=spec.name)
        return ActionResult(tool=spec.name, args=arg_dict, status=ActionStatus.OK, risk=spec.risk, output=output, duration_ms=duration)

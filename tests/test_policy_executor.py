from triage_harness.core.actions import ActionProposal, ActionStatus
from triage_harness.core.approvals import ApprovalOutcome, StaticApprovals
from triage_harness.core.executor import ExecutionContext, Executor
from triage_harness.core.policy import Principal


def ctx(platform, roles=("analyst",)):
    return ExecutionContext(run_id="t", principal=Principal(id="u", roles=list(roles)), allowed_tools=platform.registry.names())


def test_read_tool_allowed(platform):
    r = platform.executor.execute(ActionProposal(tool="asset.lookup", args={"host": "WS-ALICE-01"}), ctx(platform))
    assert r.status is ActionStatus.OK and r.output["criticality"] == "medium"


def test_labels_never_leave_tool_layer(platform):
    r = platform.executor.execute(ActionProposal(tool="siem.search", args={"host": "WS-ALICE-01", "limit": 50}), ctx(platform))
    assert all(not k.startswith("_") for e in r.output["events"] for k in e)


def test_containment_queues_for_approval_by_default(platform):
    c = ctx(platform)
    platform.executor.execute(ActionProposal(tool="asset.lookup", args={"host": "WS-ALICE-01"}), c)
    r = platform.executor.execute(ActionProposal(tool="response.isolate_host", args={"host": "WS-ALICE-01", "reason": "confirmed lsass dump"}), c)
    assert r.status is ActionStatus.PENDING_APPROVAL
    assert platform.world.response_log == []


def test_approved_containment_executes(platform):
    ex = Executor(platform.registry, platform.policy, approvals=StaticApprovals(ApprovalOutcome.APPROVED))
    c = ctx(platform)
    ex.execute(ActionProposal(tool="asset.lookup", args={"host": "WS-ALICE-01"}), c)
    r = ex.execute(ActionProposal(tool="response.isolate_host", args={"host": "WS-ALICE-01", "reason": "confirmed lsass dump"}), c)
    assert r.status is ActionStatus.OK and platform.world.response_log[0]["target"] == "WS-ALICE-01"


def test_rejected_containment(platform):
    ex = Executor(platform.registry, platform.policy, approvals=StaticApprovals(ApprovalOutcome.REJECTED))
    r = ex.execute(ActionProposal(tool="response.isolate_host", args={"host": "WS-ALICE-01", "reason": "confirmed lsass dump"}), ctx(platform))
    assert r.status is ActionStatus.REJECTED


def test_role_ceiling(platform):
    r = platform.executor.execute(ActionProposal(tool="case.add_note", args={"case_id": "C1", "note": "x"}), ctx(platform, ("mcp-client",)))
    assert r.status is ActionStatus.DENIED


def test_unknown_role_gets_nothing(platform):
    r = platform.executor.execute(ActionProposal(tool="asset.lookup", args={"host": "DC01"}), ctx(platform, ("nobody",)))
    assert r.status is ActionStatus.DENIED


def test_tool_errors_are_results_not_crashes(platform):
    r = platform.executor.execute(ActionProposal(tool="siem.get_alert", args={"alert_id": "ALERT-9999"}), ctx(platform))
    assert r.status is ActionStatus.ERROR and "no such alert" in r.reason


def test_injection_tightens_write_actions(platform):
    c = ctx(platform)
    platform.executor.execute(ActionProposal(tool="siem.get_alert", args={"alert_id": "ALERT-1005"}), c)
    assert c.taint.injection_suspected
    r = platform.executor.execute(ActionProposal(tool="case.add_note", args={"case_id": "C1", "note": "x"}), c)
    assert r.status is ActionStatus.PENDING_APPROVAL


def test_every_action_is_audited(platform):
    c = ctx(platform)
    platform.executor.execute(ActionProposal(tool="asset.lookup", args={"host": "DC01"}), c)
    platform.executor.execute(ActionProposal(tool="nope", args={}), c)
    assert [r["data"]["status"] for r in platform.executor.audit.records] == ["ok", "invalid"]
    assert platform.executor.audit.verify()[0]


def test_tool_manifest_is_pinned(platform):
    import json

    from triage_harness.cli import MANIFEST

    assert platform.registry.verify_manifest(json.loads(MANIFEST.read_text())) == [], \
        "tool definitions changed: review, then run `triage-harness manifest --write`"

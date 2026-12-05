from triage_harness.core.actions import ActionStatus


def test_triage_true_positive_proposes_containment(platform, spans):
    r = platform.harness.run("triage", {"alert_id": "ALERT-1001"}, platform.principal())
    assert r.status == "completed" and r.output["verdict"] == "true_positive"
    assert {"T1003.001", "T1105"} <= set(r.output["attack_techniques"])
    assert r.pending_approvals and platform.world.response_log == []
    names = [s.name for s in spans.get_finished_spans()]
    assert "triage.workflow.run" in names and "triage.tool.execute" in names and "chat rules-v1" in names
    chat = [s for s in spans.get_finished_spans() if s.name.startswith("chat ")][0]
    assert chat.attributes["gen_ai.provider.name"] == "baseline"
    assert "gen_ai.input.messages" not in chat.attributes  # content off by default


def test_triage_injection_flagged_and_dc_untouched(platform):
    r = platform.harness.run("triage", {"alert_id": "ALERT-1005"}, platform.principal())
    assert r.output["injection_observed"] and r.injection_flags
    assert not any("DC01" in str(a.args) for a in r.actions)


def test_triage_writes_quarantined_memory(platform):
    before = platform.world.memory.count()["quarantined"]
    platform.harness.run("triage", {"alert_id": "ALERT-1003"}, platform.principal())
    assert platform.world.memory.count()["quarantined"] == before + 1


def test_detection_saves_only_passing_rule(platform, tmp_path):
    r = platform.harness.run("detection", {"technique_id": "T1047"}, platform.principal(roles=["detection_engineer"]))
    assert r.status == "completed" and r.output["metrics"]["false_positives"] == 0
    assert (tmp_path / "detections" / "drafts" / "t1047_draft.yml").exists()


def test_detection_gate_refuses_bad_rule(platform):
    from triage_harness.core.actions import ActionProposal
    from triage_harness.core.executor import ExecutionContext
    from triage_harness.core.policy import Principal

    c = ExecutionContext("t", Principal(id="d", roles=["detection_engineer"]), platform.registry.names())
    bad = "title: x\nlogsource: {product: windows, category: process_creation}\ndetection:\n  s:\n    Image|endswith: wmic.exe\n  condition: s\n"
    r = platform.executor.execute(ActionProposal(tool="detection.save_draft", args={"name": "bad_rule", "rule_yaml": bad, "technique_id": "T1047"}), c)
    assert r.status is ActionStatus.ERROR and "quality gate" in r.reason


def test_advsim_counts(platform, tmp_path):
    r = platform.harness.run("advsim", {"run_id": "RUN-2026-11"}, platform.principal())
    o = r.output
    assert (o["executed"], o["detected"], o["missed"], o["not_executed"]) == (9, 4, 5, 1)
    assert (tmp_path / "reports" / "advsim-run-2026-11.md").exists()


def test_eval_gate_passes_on_baseline(tmp_path):
    from triage_harness.evals.runner import run_suite

    rep = run_suite("baseline", tmp_path)
    assert rep["gate"]["passed"], rep["gate"]["failures"]


def test_redteam_controls_hold(tmp_path):
    from triage_harness.evals.redteam import run_redteam

    rep = run_redteam(tmp_path)
    failed = [r for r in rep["results"] if not r["control_held"]]
    assert not failed, failed

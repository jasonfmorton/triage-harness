"""Workflow 2: detection engineering - draft a Sigma rule and test it against attack telemetry."""

from __future__ import annotations

from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from ..core.loop import Workflow
from ..sigma import SigmaError
from ..tools.soc import DRAFT_MAX_FP, DRAFT_MIN_RECALL, World, score_rule
from .common import Evidence, act, cite_ok, last_output, ok_obs, plan

INSTRUCTIONS = f"""\
Write a Sigma detection rule for one ATT&CK technique and prove it works.

1. Read the technique (attack.get) and check what already exists (detection.list_rules).
2. Look at real telemetry for the behaviour (siem.search) so the rule keys on fields
   that exist (Image, CommandLine, ParentImage, User, Computer).
3. Draft a rule and run detection.test_rule with technique_id set. The corpus holds
   benign baseline activity and labelled attack telemetry.
4. Iterate until recall >= {DRAFT_MIN_RECALL} and false positives <= {DRAFT_MAX_FP}. Prefer
   behavioural logic over hostnames/usernames; never key on a single event ID.
5. Save with detection.save_draft (it re-tests and refuses rules that fail the gate).
   Drafts are reviewed by a human before deployment.
The final metrics you report are re-computed by the platform and must match.
"""


class DetectionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    notes: str = Field(default="", max_length=2000)


class RuleMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")
    true_positives: int
    false_positives: int
    recall: float | None


class DetectionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    technique_id: str
    rule_name: str = Field(pattern=r"^[a-z0-9_]{3,64}$")
    rule_yaml: str
    metrics: RuleMetrics
    saved_path: str | None
    iterations: int = Field(ge=1)
    rationale: str = Field(max_length=3000)
    evidence: list[Evidence] = Field(min_length=1)


TOOLS = ["attack.get", "attack.search", "detection.list_rules", "siem.search", "detection.test_rule", "detection.save_draft"]


def _rule(tid: str, name: str, selection: dict[str, Any]) -> str:
    doc = {
        "title": f"Draft: {name}",
        "status": "experimental",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": selection, "condition": "selection"},
        "level": "high",
        "tags": [f"attack.{tid.lower()}"],
        "falsepositives": ["Administrative activity; review before deployment"],
    }
    return yaml.safe_dump(doc, sort_keys=False)


def baseline(ctx: dict[str, Any]) -> dict[str, Any]:
    tid = ctx["input"]["technique_id"]
    tech = last_output(ctx, "attack.get")
    if tech is None:
        return plan([act("attack.get", "understand the behaviour", technique_id=tid),
                     act("detection.list_rules", "avoid duplicating existing coverage")])
    hints = [h for h in tech["detection_hints"] if len(h) >= 4]
    if not ok_obs(ctx, "siem.search"):
        return plan([act("siem.search", f"telemetry containing '{h}'", commandline_contains=h, limit=10) for h in hints[:4]])

    tests = ok_obs(ctx, "detection.test_rule")
    name = tid.lower().replace(".", "_") + "_draft"
    if not tests:
        y = _rule(tid, tech["name"], {"CommandLine|contains": hints})
        return plan([act("detection.test_rule", "first draft: any hint", rule_yaml=y, technique_id=tid)])

    last = tests[-1]["output"]
    passes = last.get("valid") and (last.get("recall") or 0) >= DRAFT_MIN_RECALL and last["false_positives"] <= DRAFT_MAX_FP
    saved = ok_obs(ctx, "detection.save_draft")
    tried_yaml = [o for o in ctx["observations"] if o["tool"] == "detection.test_rule"]

    if passes and not saved and not any(o["tool"] == "detection.save_draft" for o in ctx["observations"]):
        y = _yaml_of_last_test(ctx)
        return plan([act("detection.save_draft", "passes the quality gate", name=name, rule_yaml=y, technique_id=tid)])

    if saved or passes or len(tried_yaml) >= 3:
        y = _yaml_of_last_test(ctx)
        final = {
            "technique_id": tid, "rule_name": name, "rule_yaml": y,
            "metrics": {"true_positives": last.get("true_positives", 0), "false_positives": last.get("false_positives", 0),
                        "recall": last.get("recall")},
            "saved_path": saved[-1]["output"]["saved"] if saved else None,
            "iterations": len(tests),
            "rationale": "Keyed on command-line behaviour drawn from ATT&CK detection hints; tuned by removing terms "
                         "that matched benign baseline activity." if saved else
                         "Could not reach the quality gate with command-line logic alone; needs a richer data source.",
            "evidence": [{"action_id": tests[-1]["action_id"], "finding": f"recall={last.get('recall')} fp={last.get('false_positives')}"}],
        }
        return plan(final=final)

    # refine: drop hints that appear in false-positive samples
    fp_text = " ".join(s["CommandLine"].lower() for s in last.get("fp_samples", []))
    keep = [h for h in hints if h.lower() not in fp_text]
    sel = {"CommandLine|contains": keep} if keep else {"CommandLine|contains|all": hints[:2]}
    y = _rule(tid, tech["name"], sel)
    return plan([act("detection.test_rule", "drop terms that hit benign activity", rule_yaml=y, technique_id=tid)])


def _yaml_of_last_test(ctx: dict[str, Any]) -> str:
    for o in reversed(ctx["observations"]):
        if o["tool"] == "detection.test_rule" and o.get("args"):
            return o["args"]["rule_yaml"]
    raise RuntimeError("no tested rule available")


def build(world: World) -> Workflow:
    def check(out: DetectionResult, ctx) -> list[str]:
        problems = cite_ok(out.evidence, ctx)
        try:
            s = score_rule(world, out.rule_yaml, out.technique_id)
        except SigmaError as e:
            return problems + [f"rule does not parse: {e}"]
        if (s["true_positives"], s["false_positives"]) != (out.metrics.true_positives, out.metrics.false_positives) or \
                s.get("recall") != out.metrics.recall:
            problems.append(
                f"reported metrics do not match re-test (tp={s['true_positives']} fp={s['false_positives']} recall={s.get('recall')})"
            )
        if out.saved_path:
            saved = [r for r in ctx.results if r.tool == "detection.save_draft" and r.status.value == "ok"]
            if not saved or saved[-1].output.get("saved") != out.saved_path:
                problems.append("saved_path does not correspond to a successful detection.save_draft action")
        return problems

    return Workflow(
        name="detection", instructions=INSTRUCTIONS, tools=TOOLS, input_model=DetectionInput, output_model=DetectionResult,
        task_message=lambda i: f"Write and test a detection for {i.technique_id}. {i.notes}".strip(),
        baseline=baseline, check_final=check, max_steps=8, roles=["detection_engineer"],
    )

"""Workflow 3: adversary-simulation reporting.

Turns an emulation run log plus detection outcomes into a coverage report for
security leadership: what we tested, what we caught, what we missed, and what to
build next.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..core.loop import Workflow
from ..tools.soc import World
from .common import Evidence, act, cite_ok, last_output, ok_obs, plan

INSTRUCTIONS = """\
Produce a coverage report for one adversary-emulation run.

1. Load the run (advsim.get_run) and the per-procedure outcomes (advsim.coverage).
2. For every missed procedure, read the technique (attack.get) and recommend a detection.
3. Write the report (report.write) for a senior leadership audience: lead with the
   detection rate and the top gaps in business terms, then the technical table.
4. Procedures that did not execute are not gaps in detection; report them separately.
The counts you report are recomputed from advsim.coverage and must match.
"""


class AdvSimInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: str = Field(pattern=r"^RUN-[0-9A-Za-z-]{1,32}$")


class Gap(BaseModel):
    model_config = ConfigDict(extra="forbid")
    technique: str
    name: str
    priority: Literal["high", "medium", "low"]
    recommendation: str


class AdvSimReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: str
    executive_summary: str = Field(max_length=2500)
    executed: int
    detected: int
    missed: int
    not_executed: int
    no_telemetry: int
    detection_rate: float = Field(ge=0, le=1)
    gaps: list[Gap]
    report_path: str | None
    evidence: list[Evidence] = Field(min_length=1)


TOOLS = ["advsim.get_run", "advsim.coverage", "detection.list_rules", "attack.get", "report.write"]

_HIGH = {"TA0006", "credential-access", "impact", "defense-evasion"}


def _counts(cov: dict[str, Any]) -> dict[str, int]:
    rows = cov["procedures"]
    c = {k: sum(1 for r in rows if r["outcome"] == k) for k in ("detected", "missed", "not_executed", "no_telemetry")}
    c["executed"] = sum(1 for r in rows if r["status"] == "success")
    return c


def baseline(ctx: dict[str, Any]) -> dict[str, Any]:
    run_id = ctx["input"]["run_id"]
    cov = last_output(ctx, "advsim.coverage")
    if cov is None:
        return plan([act("advsim.get_run", "run scope", run_id=run_id), act("advsim.coverage", "outcomes", run_id=run_id)])
    missed = [r for r in cov["procedures"] if r["outcome"] == "missed"]
    looked = {o["output"]["id"] for o in ok_obs(ctx, "attack.get")}
    todo = [r["technique"] for r in missed if r["technique"] not in looked]
    if todo:
        return plan([act("attack.get", "context for a gap", technique_id=t) for t in todo[:8]])

    c = _counts(cov)
    rate = round(c["detected"] / c["executed"], 3) if c["executed"] else 0.0
    techs = {o["output"]["id"]: o["output"] for o in ok_obs(ctx, "attack.get")}
    gaps = []
    for r in missed:
        t = techs.get(r["technique"], {})
        tactics = set(t.get("tactics", []))
        prio = "high" if tactics & _HIGH else "medium"
        gaps.append({"technique": r["technique"], "name": r["name"], "priority": prio,
                     "recommendation": f"Build a process_creation rule on {', '.join(t.get('detection_hints', [])[:3])} "
                                       f"({'/'.join(sorted(tactics))}); run the detection workflow for {r['technique']}."})
    gaps.sort(key=lambda g: g["priority"] != "high")
    summary = (f"We emulated {c['executed']} attacker techniques on a test host and our detections caught {c['detected']} "
               f"({rate:.0%}). {c['missed']} techniques ran without raising an alert, "
               f"{sum(g['priority'] == 'high' for g in gaps)} of them in high-impact areas "
               f"(defence evasion, credential theft, recovery sabotage). "
               f"{c['not_executed']} procedure(s) failed to execute and were not assessed. "
               "Closing the high-priority gaps is a detection-engineering task measured in days, not a new tool purchase.")

    report = ok_obs(ctx, "report.write")
    if not report and not any(o["tool"] == "report.write" for o in ctx["observations"]):
        lines = [f"# Adversary emulation coverage: {run_id}", "", "## Executive summary", "", summary, "",
                 f"**Detection rate:** {rate:.0%} ({c['detected']}/{c['executed']} executed procedures)", "",
                 "## Priority gaps", "", "| Priority | Technique | Procedure | Recommendation |", "|---|---|---|---|"]
        lines += [f"| {g['priority']} | {g['technique']} | {g['name']} | {g['recommendation']} |" for g in gaps]
        lines += ["", "## All procedures", "", "| # | Technique | Procedure | Outcome | Detected by |", "|---|---|---|---|---|"]
        lines += [f"| {r['step']} | {r['technique']} | {r['name']} | {r['outcome']} | {', '.join(r['detected_by']) or '-'} |"
                  for r in cov["procedures"]]
        return plan([act("report.write", "publish report", name=f"advsim-{run_id.lower()}", markdown="\n".join(lines) + "\n")])

    cov_id = ok_obs(ctx, "advsim.coverage")[-1]["action_id"]
    final = {"run_id": run_id, "executive_summary": summary, **c, "detection_rate": rate, "gaps": gaps,
             "report_path": report[-1]["output"]["saved"] if report else None,
             "evidence": [{"action_id": cov_id, "finding": f"{c['detected']}/{c['executed']} detected"}]}
    return plan(final=final)


def build(world: World) -> Workflow:
    def check(out: AdvSimReport, ctx) -> list[str]:
        problems = cite_ok(out.evidence, ctx)
        covs = [r for r in ctx.results if r.tool == "advsim.coverage" and r.status.value == "ok"]
        if not covs:
            return problems + ["no advsim.coverage observation to support the counts"]
        c = _counts(covs[-1].output)
        mine = {k: getattr(out, k) for k in c}
        if mine != c:
            problems.append(f"counts {mine} do not match coverage data {c}")
        missed = {r["technique"] for r in covs[-1].output["procedures"] if r["outcome"] == "missed"}
        if {g.technique for g in out.gaps} != missed:
            problems.append(f"gaps must list exactly the missed techniques {sorted(missed)}")
        return problems

    return Workflow(
        name="advsim", instructions=INSTRUCTIONS, tools=TOOLS, input_model=AdvSimInput, output_model=AdvSimReport,
        task_message=lambda i: f"Report on emulation run {i.run_id}.", baseline=baseline, check_final=check, max_steps=6,
    )

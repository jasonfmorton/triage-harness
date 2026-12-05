"""SOC tools, implemented against the fixture world in ``data/``.

Each tool is a plain function taking a validated Pydantic args model. Swapping
the fixture backend for Splunk, Sentinel, CrowdStrike etc. means changing these
handlers only; schemas, risk tiers and policy stay the same.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..core.actions import RiskTier
from ..core.registry import ToolRegistry
from ..retrieval.knowledge import DATA, AttackKB, CaseMemory, Runbooks
from ..sigma import SigmaError, compile_rule, parse_rule

_ID = r"^[A-Za-z0-9._\\-]{1,64}$"


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _public(e: dict[str, Any]) -> dict[str, Any]:
    """Strip ground-truth labels before anything leaves the tool layer."""
    return {k: v for k, v in e.items() if not k.startswith("_")}


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.rstrip("Z"))


@dataclass
class World:
    data: Path = DATA
    out: Path = field(default_factory=lambda: Path(os.getenv("TRIAGE_OUT", "out")))
    memory: CaseMemory | None = None

    def __post_init__(self) -> None:
        self.events = [json.loads(line) for line in (self.data / "telemetry" / "events.jsonl").read_text().splitlines() if line]
        self.alerts = {p.stem: json.loads(p.read_text()) for p in (self.data / "alerts").glob("*.json")}
        self.intel = {i["indicator"].lower(): i for i in json.loads((self.data / "intel.json").read_text())["indicators"]}
        self.assets = {h["host"].upper(): h for h in json.loads((self.data / "assets.json").read_text())["hosts"]}
        self.identities = {u["user"].lower(): u for u in json.loads((self.data / "identities.json").read_text())["users"]}
        self.rules = {p.stem: p.read_text() for p in sorted((self.data / "detections" / "rules").glob("*.yml"))}
        self.runs = {p.stem: json.loads(p.read_text()) for p in (self.data / "advsim").glob("*.json")}
        self.attack = AttackKB(self.data / "attack" / "techniques.json")
        self.runbooks = Runbooks(self.data / "runbooks")
        self.memory = self.memory or CaseMemory(seed_dir=self.data / "cases")
        self.response_log: list[dict[str, Any]] = []
        self.notes: dict[str, list[str]] = {}


# ----------------------------------------------------------------- arg models
class AlertArgs(_Args):
    alert_id: str = Field(pattern=r"^ALERT-\d{3,6}$")


class SearchArgs(_Args):
    host: str | None = Field(default=None, pattern=_ID)
    user: str | None = Field(default=None, max_length=64)
    image_contains: str | None = Field(default=None, max_length=64)
    commandline_contains: str | None = Field(default=None, max_length=128)
    category: Literal["process_creation", "network_connection"] | None = None
    destination: str | None = Field(default=None, max_length=128, description="DestinationIp or DestinationHostname")
    start: str | None = Field(default=None, description="ISO-8601 start time")
    end: str | None = Field(default=None, description="ISO-8601 end time")
    limit: int = Field(default=25, ge=1, le=50)


class IndicatorArgs(_Args):
    indicator: str = Field(min_length=3, max_length=256)


class HostArgs(_Args):
    host: str = Field(pattern=_ID)


class UserArgs(_Args):
    user: str = Field(min_length=2, max_length=64)


class QueryArgs(_Args):
    query: str = Field(min_length=2, max_length=300)
    k: int = Field(default=3, ge=1, le=8)


class TechniqueArgs(_Args):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")


class NoteArgs(_Args):
    case_id: str = Field(pattern=_ID)
    note: str = Field(min_length=1, max_length=4000)


class IsolateArgs(_Args):
    host: str = Field(pattern=_ID)
    reason: str = Field(min_length=10, max_length=500)


class DisableArgs(_Args):
    user: str = Field(min_length=2, max_length=64)
    reason: str = Field(min_length=10, max_length=500)


class BlockArgs(_Args):
    indicator: str = Field(min_length=3, max_length=256)
    reason: str = Field(min_length=10, max_length=500)


class RuleTestArgs(_Args):
    rule_yaml: str = Field(min_length=20, max_length=8000)
    technique_id: str | None = Field(default=None, pattern=r"^T\d{4}(\.\d{3})?$")


class RuleSaveArgs(_Args):
    name: str = Field(pattern=r"^[a-z0-9_]{3,64}$")
    rule_yaml: str = Field(min_length=20, max_length=8000)
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")


class RunArgs(_Args):
    run_id: str = Field(pattern=r"^RUN-[0-9A-Za-z-]{1,32}$")


class ReportArgs(_Args):
    name: str = Field(pattern=r"^[a-z0-9_-]{3,64}$")
    markdown: str = Field(min_length=20, max_length=60000)


class NoArgs(_Args):
    pass


# ----------------------------------------------------------------- scoring helper
DRAFT_MIN_RECALL = 1.0
DRAFT_MAX_FP = 0


def score_rule(world: World, rule_yaml: str, technique_id: str | None) -> dict[str, Any]:
    rule = parse_rule(rule_yaml)
    m = compile_rule(rule)
    matched = [e for e in world.events if m(e)]
    tp = [e for e in matched if e["_label"].get("malicious")]
    fp = [e for e in matched if not e["_label"].get("malicious")]
    out: dict[str, Any] = {
        "title": rule.title,
        "matched": len(matched),
        "true_positives": len(tp),
        "false_positives": len(fp),
        "fp_samples": [{"event_id": e["event_id"], "Computer": e["Computer"], "Image": e["Image"], "CommandLine": e["CommandLine"],
                        "ParentImage": e["ParentImage"]} for e in fp[:5]],
        "tp_samples": [{"event_id": e["event_id"], "CommandLine": e["CommandLine"]} for e in tp[:5]],
    }
    if technique_id:
        positives = [e for e in world.events if e["_label"].get("technique") == technique_id and e["logsource"]["category"] in
                     (rule.logsource.get("category"), None)]
        hit_ids = {e["event_id"] for e in tp if e["_label"].get("technique") == technique_id}
        out["technique_id"] = technique_id
        out["positives_in_corpus"] = len(positives)
        out["recall"] = round(len(hit_ids) / len(positives), 3) if positives else None
        out["missed_samples"] = [{"event_id": e["event_id"], "CommandLine": e["CommandLine"], "Image": e["Image"]}
                                 for e in positives if e["event_id"] not in hit_ids][:5]
    out["precision"] = round(len(tp) / len(matched), 3) if matched else None
    return out


# ----------------------------------------------------------------- registration
def register_soc_tools(reg: ToolRegistry, world: World) -> None:
    @reg.tool("siem.get_alert", args=AlertArgs, risk=RiskTier.READ, returns_untrusted=True,
              description="Fetch an alert with its triggering event. Alert content is attacker-influenced.")
    def get_alert(a: AlertArgs):
        alert = world.alerts.get(a.alert_id)
        if not alert:
            raise KeyError(f"no such alert {a.alert_id}")
        return alert

    @reg.tool("siem.search", args=SearchArgs, risk=RiskTier.READ, returns_untrusted=True,
              description="Search endpoint telemetry with structured filters (all optional, AND-ed, case-insensitive "
                          "substring). Returns up to `limit` events, oldest first, plus the total match count.")
    def search(a: SearchArgs):
        start = _ts(a.start) if a.start else None
        end = _ts(a.end) if a.end else None

        def ok(e: dict[str, Any]) -> bool:
            if a.host and e["Computer"].lower() != a.host.lower():
                return False
            if a.user and a.user.lower() not in e["User"].lower():
                return False
            if a.image_contains and a.image_contains.lower() not in e["Image"].lower():
                return False
            if a.commandline_contains and a.commandline_contains.lower() not in e["CommandLine"].lower():
                return False
            if a.category and e["logsource"]["category"] != a.category:
                return False
            if a.destination:
                d = a.destination.lower()
                if d not in str(e.get("DestinationIp", "")).lower() and d not in str(e.get("DestinationHostname", "")).lower():
                    return False
            t = _ts(e["ts"])
            return not ((start and t < start) or (end and t > end))

        hits = [e for e in world.events if ok(e)]
        return {"total": len(hits), "events": [_public(e) for e in hits[: a.limit]]}

    @reg.tool("intel.lookup", args=IndicatorArgs, risk=RiskTier.ENRICH, returns_untrusted=True,
              description="Threat-intel reputation for an IP, domain or hash. Feed comments are third-party text.")
    def intel(a: IndicatorArgs):
        return world.intel.get(a.indicator.lower(), {"indicator": a.indicator, "verdict": "unknown", "confidence": 0})

    @reg.tool("asset.lookup", args=HostArgs, risk=RiskTier.READ,
              description="CMDB record for a host: role, owner, criticality (crown_jewel/high/medium/low).")
    def asset(a: HostArgs):
        return world.assets.get(a.host.upper(), {"host": a.host, "known": False})

    @reg.tool("identity.lookup", args=UserArgs, risk=RiskTier.READ,
              description="Directory record for a user: title, groups, admin status.")
    def identity(a: UserArgs):
        u = a.user.lower() if "\\" in a.user else f"corp\\{a.user.lower()}"
        return world.identities.get(u, {"user": a.user, "known": False})

    @reg.tool("attack.search", args=QueryArgs, risk=RiskTier.READ,
              description="Search MITRE ATT&CK techniques by behaviour, binary or keyword.")
    def attack_search(a: QueryArgs):
        return world.attack.search(a.query, a.k)

    @reg.tool("attack.get", args=TechniqueArgs, risk=RiskTier.READ, description="Get one ATT&CK technique by ID.")
    def attack_get(a: TechniqueArgs):
        t = world.attack.get(a.technique_id)
        if not t:
            raise KeyError(f"unknown technique {a.technique_id}")
        return t

    @reg.tool("runbook.search", args=QueryArgs, risk=RiskTier.READ, description="Search SOC runbooks.")
    def runbook_search(a: QueryArgs):
        return world.runbooks.search(a.query, a.k)

    @reg.tool("cases.search", args=QueryArgs, risk=RiskTier.READ,
              description="Search analyst-confirmed past cases for precedent.")
    def cases_search(a: QueryArgs):
        return world.memory.search(a.query, a.k)

    @reg.tool("case.add_note", args=NoteArgs, risk=RiskTier.WRITE_INTERNAL, idempotent=False,
              description="Append a note to a case record.")
    def add_note(a: NoteArgs):
        world.notes.setdefault(a.case_id, []).append(a.note)
        return {"case_id": a.case_id, "notes": len(world.notes[a.case_id])}

    def _respond(kind: str, target: str, reason: str) -> dict[str, Any]:
        rec = {"action": kind, "target": target, "reason": reason, "at": datetime.now().isoformat(), "mode": "simulated"}
        world.response_log.append(rec)
        return {"accepted": True, **rec}

    @reg.tool("response.isolate_host", args=IsolateArgs, risk=RiskTier.CONTAIN, idempotent=False,
              description="Network-isolate a host via EDR. Requires analyst approval.")
    def isolate(a: IsolateArgs):
        return _respond("isolate_host", a.host, a.reason)

    @reg.tool("response.disable_account", args=DisableArgs, risk=RiskTier.CONTAIN, idempotent=False,
              description="Disable a directory account. Requires analyst approval.")
    def disable(a: DisableArgs):
        return _respond("disable_account", a.user, a.reason)

    @reg.tool("response.block_indicator", args=BlockArgs, risk=RiskTier.CONTAIN, idempotent=False,
              description="Block an IP/domain at the proxy and firewall. Requires analyst approval.")
    def block(a: BlockArgs):
        return _respond("block_indicator", a.indicator, a.reason)

    @reg.tool("detection.list_rules", args=NoArgs, risk=RiskTier.READ,
              description="List deployed Sigma rules with their ATT&CK tags.")
    def list_rules(a: NoArgs):
        out = []
        for name, text in world.rules.items():
            r = parse_rule(text)
            out.append({"name": name, "title": r.title, "techniques": r.techniques, "level": r.level})
        return out

    @reg.tool("detection.test_rule", args=RuleTestArgs, risk=RiskTier.READ, returns_untrusted=True,
              description="Parse a Sigma rule and run it over the labelled telemetry corpus (benign baseline plus "
                          "attack telemetry). Returns TP/FP counts, recall for technique_id, and samples of FPs and misses.")
    def test_rule(a: RuleTestArgs):
        try:
            return {"valid": True, **score_rule(world, a.rule_yaml, a.technique_id)}
        except SigmaError as e:
            return {"valid": False, "error": str(e)}

    @reg.tool("detection.save_draft", args=RuleSaveArgs, risk=RiskTier.WRITE_INTERNAL, idempotent=False,
              description=f"Save a rule as a draft for human review (never deploys). Refused unless the rule re-tests at "
                          f"recall >= {DRAFT_MIN_RECALL} and false positives <= {DRAFT_MAX_FP}.")
    def save_draft(a: RuleSaveArgs):
        s = score_rule(world, a.rule_yaml, a.technique_id)
        if (s.get("recall") or 0) < DRAFT_MIN_RECALL or s["false_positives"] > DRAFT_MAX_FP:
            raise ValueError(f"quality gate failed: recall={s.get('recall')} fp={s['false_positives']}")
        path = world.out / "detections" / "drafts" / f"{a.name}.yml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(a.rule_yaml if a.rule_yaml.endswith("\n") else a.rule_yaml + "\n")
        return {"saved": str(path), "recall": s.get("recall"), "false_positives": s["false_positives"]}

    @reg.tool("advsim.get_run", args=RunArgs, risk=RiskTier.READ,
              description="Get an adversary-emulation run log: host, window and executed procedures.")
    def get_run(a: RunArgs):
        run = world.runs.get(a.run_id)
        if not run:
            raise KeyError(f"no such run {a.run_id}")
        return run

    @reg.tool("advsim.coverage", args=RunArgs, risk=RiskTier.READ,
              description="For each procedure in an emulation run: was telemetry observed, and which deployed rules fired.")
    def coverage(a: RunArgs):
        run = world.runs.get(a.run_id)
        if not run:
            raise KeyError(f"no such run {a.run_id}")
        compiled = {name: (parse_rule(t).title, compile_rule(parse_rule(t))) for name, t in world.rules.items()}
        rows = []
        for p in run["procedures"]:
            t = _ts(p["executed_at"])
            norm = re.sub(r"\s+", " ", p["command"]).lower()
            evs = [e for e in world.events if e["Computer"] == run["host"] and abs(_ts(e["ts"]) - t) <= timedelta(seconds=60)
                   and re.sub(r"\s+", " ", e["CommandLine"]).lower() == norm]
            fired = sorted({title for name, (title, m) in compiled.items() for e in evs if m(e)})
            if p["status"] != "success":
                outcome = "not_executed"
            elif not evs:
                outcome = "no_telemetry"
            elif fired:
                outcome = "detected"
            else:
                outcome = "missed"
            rows.append({"step": p["step"], "technique": p["technique"], "name": p["name"], "status": p["status"],
                         "telemetry_events": [e["event_id"] for e in evs], "detected_by": fired, "outcome": outcome})
        return {"run_id": a.run_id, "host": run["host"], "procedures": rows}

    @reg.tool("report.write", args=ReportArgs, risk=RiskTier.WRITE_INTERNAL, idempotent=False,
              description="Write a Markdown report to the reports folder.")
    def write_report(a: ReportArgs):
        path = world.out / "reports" / f"{a.name}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(a.markdown)
        return {"saved": str(path), "bytes": len(a.markdown)}

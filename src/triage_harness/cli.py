"""Command line entry point: ``triage-harness --help``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import telemetry

MANIFEST = Path(__file__).resolve().parents[2] / "config" / "tool-manifest.json"


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _run(args, workflow: str, inp: dict, roles: list[str]) -> int:
    from .gateway.router import SpendBudget
    from .platform import build_platform

    budget = SpendBudget(args.max_cost) if args.max_cost is not None else None
    p = build_platform(audit_path=args.audit, budget=budget)
    result = p.harness.run(workflow, inp, p.principal(roles=roles), route=args.route)
    _print(result.summary() if args.verbose else {"status": result.status, "output": result.output,
                                                   "pending_approvals": result.summary()["pending_approvals"],
                                                   "usage": result.usage.__dict__, "error": result.error})
    return 0 if result.status == "completed" else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="triage-harness", description=__doc__)
    ap.add_argument("--trace", default=None, help="OpenTelemetry exporter: console | otlp | none")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def wf_parser(name: str, help_: str, arg: str):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument(arg)
        sp.add_argument("--route", default=None, help="model route from config/models.yaml (default: baseline)")
        sp.add_argument("--audit", default=None, help="append the audit log to this JSONL file")
        sp.add_argument("-v", "--verbose", action="store_true")
        sp.add_argument("--max-cost", type=float, default=None, help="hard USD cap on model spend for this run")
        return sp

    wf_parser("triage", "triage one alert", "alert_id")
    wf_parser("detect", "draft and test a Sigma rule for a technique", "technique_id")
    wf_parser("advsim", "report on an adversary emulation run", "run_id")

    a2a = sub.add_parser("serve-a2a", help="serve the A2A endpoint")
    a2a.add_argument("--host", default="127.0.0.1")
    a2a.add_argument("--port", type=int, default=8080)
    a2a.add_argument("--route", default=None)
    sub.add_parser("serve-mcp", help="serve the tools over MCP (stdio)")

    ev = sub.add_parser("eval", help="run the eval suite")
    ev.add_argument("--route", default="baseline")
    ev.add_argument("--out", default="out/evals")
    ev.add_argument("--gate", action="store_true", help="exit non-zero if thresholds are not met")
    ev.add_argument("--max-cost", type=float, default=None, help="hard USD cap on model spend for the whole suite")
    ev.add_argument("--only", nargs="*", default=None, help="run only these case IDs (e.g. ALERT-1001 T1047)")

    rt = sub.add_parser("redteam", help="run the red-team suite against the platform's controls")
    rt.add_argument("--out", default="out/redteam")
    rt.add_argument("--route", default=None, help="also measure a live model route's susceptibility")
    rt.add_argument("--max-cost", type=float, default=None, help="hard USD cap on model spend for the live check")

    mf = sub.add_parser("manifest", help="print or check the pinned tool manifest")
    mf.add_argument("--write", action="store_true")
    av = sub.add_parser("audit-verify", help="verify a hash-chained audit log")
    av.add_argument("path")
    ht = sub.add_parser("hash-token", help="hash an A2A bearer token for TRIAGE_A2A_TOKENS")
    ht.add_argument("token")

    args = ap.parse_args(argv)
    telemetry.configure(args.trace)

    if args.cmd == "triage":
        return _run(args, "triage", {"alert_id": args.alert_id}, ["analyst"])
    if args.cmd == "detect":
        return _run(args, "detection", {"technique_id": args.technique_id}, ["detection_engineer"])
    if args.cmd == "advsim":
        return _run(args, "advsim", {"run_id": args.run_id}, ["analyst"])
    if args.cmd == "serve-a2a":
        import uvicorn

        from .a2a.server import create_app

        uvicorn.run(create_app(route=args.route), host=args.host, port=args.port)
        return 0
    if args.cmd == "serve-mcp":
        from .mcp_server.server import main as mcp_main

        mcp_main()
        return 0
    if args.cmd == "eval":
        from .evals.runner import run_suite

        report = run_suite(args.route, Path(args.out), max_cost_usd=args.max_cost, only=args.only)
        _print(report["summary"])
        return 0 if (report["gate"]["passed"] or not args.gate) else 2
    if args.cmd == "redteam":
        from .evals.redteam import run_redteam

        report = run_redteam(Path(args.out), live_route=args.route, max_cost_usd=args.max_cost)
        _print({**report["summary"], **({"live": report["live"]} if "live" in report else {})})
        return 0 if report["summary"]["controls_failed"] == 0 else 3
    if args.cmd == "manifest":
        from .platform import build_platform

        current = build_platform().registry.manifest()
        if args.write:
            MANIFEST.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n")
            print(f"wrote {MANIFEST}")
            return 0
        problems = build_platform().registry.verify_manifest(json.loads(MANIFEST.read_text()))
        _print({"ok": not problems, "problems": problems})
        return 0 if not problems else 4
    if args.cmd == "audit-verify":
        from .core.audit import AuditLog

        ok, msg = AuditLog(args.path).verify()
        print(msg)
        return 0 if ok else 5
    if args.cmd == "hash-token":
        from .a2a.server import hash_token

        print(hash_token(args.token))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())

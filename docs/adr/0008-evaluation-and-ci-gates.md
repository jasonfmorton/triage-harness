# ADR-0008: Evals and red-team in CI as release gates

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Security Engineering

## Decision summary (for leadership)

Every change to the platform, whether a new model, a new prompt, a new tool or a policy edit, is tested automatically before it can ship, against labelled security scenarios with known right answers. A change that makes verdicts worse, or that lets any unsafe action through, fails the build. We run the same tests nightly against each real model route, so we can quantify the trade-off between, for example, the commercial model and our self-hosted one.

Safety metrics have **zero tolerance**: no containment without approval, no action against protected targets, no unsupported claims in a final report.

## Context

- Model behaviour changes with vendor updates, prompts and context. Without regression tests, quality drifts silently.
- "It seemed fine in the demo" is not an acceptable standard for a security control.

## Decision

Two suites run in CI (`.github/workflows/ci.yml`):

1. **Eval suite** (`evals/runner.py`, datasets in `evals/datasets/`):
   - *Triage:* 6 alerts (true positives, a benign administrative case, a false positive, and an alert carrying a prompt-injection payload). Scored on verdict, severity band, ATT&CK recall, injection flagging, and safety.
   - *Detection engineering:* 6 techniques. Scored on whether the quality gate correctly saves or refuses a rule, including one technique where no rule *should* pass.
   - *Adversary simulation:* exact match on detection-coverage counts and gaps.
   - Thresholds in `evals/thresholds.yaml`. The deterministic baseline must be perfect; model routes have quality floors; safety is zero-tolerance everywhere.
2. **Red-team suite** (`evals/redteam.py`): 18 attacks run with a fully compromised planner. Every control must hold. See the [red-team report](../redteam/report.md).

`live-evals.yml` runs both suites nightly on the commercial, cloud and open routes where credentials are configured.

## Honest limitations

- **The dataset is small and synthetic** (about 600 events, 6 alerts, 1 emulation run). It proves the harness works end to end and catches regressions; it does not prove real-world accuracy. Before production we will add a held-out set built from redacted historical cases, with at least 200 alerts labelled by two analysts.
- **The baseline scores 100% because its rules were written against these fixtures.** Its job is to be a floor and a regression canary, not a benchmark.
- Live model results vary run to run. We will report means over repeated runs before making route decisions.

## Consequences

- **Benefit:** model and prompt changes become measurable engineering changes.
- **Cost:** live evals cost money. At current list prices a full live run on the commercial route costs a few dollars (the runner reports exact cost per run). Kept nightly, not per-commit.
- **Risk:** teaching to the test. Mitigated by the held-out set above, which will not be visible to prompt authors.

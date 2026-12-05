# ADR-0001: The model plans; deterministic code acts

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Security Engineering

## Decision summary (for leadership)

The AI model in this platform never touches a production system. It reads evidence and *proposes* next steps as structured requests. A separate, conventional software component (the "executor") checks each request against our rules, gets human sign-off where needed, runs it, and records it in a tamper-evident log. If the model is wrong, confused or manipulated by an attacker, the worst it can do is propose something that gets refused.

**What this means for the business:** we get most of the speed benefit of AI-driven investigation while keeping the risk profile of an ordinary, auditable automation system. Auditors and regulators can be shown exactly which rules govern every action, independent of how the model behaves.

## Context

- Security operations has more alerts than analysts. AI models are now good at the investigative legwork (gathering context, correlating events, writing up findings).
- The same models can be steered by text they read. In a SOC, much of what the model reads (command lines, email subjects, threat-feed comments) is written by attackers. This "prompt injection" has no complete fix today.
- Products that let a model call tools directly put the model's judgement on the critical path for every action. A single successful injection could isolate a domain controller or disable an executive's account.

## Decision

Split every workflow into two roles:

1. **Planner (model):** gets the task, the tool catalogue and the observations so far. Returns a plan: up to eight typed action proposals, or a final answer.
2. **Executor (code):** for each proposal it checks that the tool exists and is in scope for this workflow, validates the arguments, applies the authorization policy (ADR-0004), asks a human where required, runs the tool, and writes an audit record. Tool output goes back to the planner as fenced, labelled evidence.

Final answers are validated too: every finding must cite a real observation, ATT&CK IDs must exist, and reported numbers are recomputed by code.

## Options considered

| Option | Speed to value | Risk if the model is manipulated | Auditability | Verdict |
|---|---|---|---|---|
| Model calls tools directly (typical agent framework) | Fastest | High: model judgement is the only control | Low: behaviour lives in prompts | Rejected |
| **Model plans, code executes (chosen)** | Fast | Bounded by policy | High: rules are code and config | **Chosen** |
| Model only summarises; humans do everything | Slow | Minimal | High | Rejected: leaves most of the value on the table |
| Fixed playbooks (SOAR) with no model | Medium | Minimal | High | Kept as the deterministic baseline every model must beat (ADR-0008) |

## Consequences

**Benefits**
- Prompt injection becomes a nuisance rather than a breach: the red-team suite assumes a fully compromised planner and all 18 controls hold (see [red-team report](../redteam/report.md)).
- The same safety layer applies whichever model is behind it (ADR-0003). Changing vendors does not mean re-certifying the controls.
- Every decision is replayable from the audit log.

**Costs**
- More engineering than wiring a model straight to APIs: tools need typed schemas and risk ratings.
- Slightly slower investigations (one model round-trip per step instead of streaming tool calls). In practice 3 to 6 steps per alert.

**Risks and mitigations**
- *The model can still reach a wrong conclusion.* Containment always needs a human (ADR-0004), and benign closures are blocked when the evidence shows signs of manipulation.
- *Policy can be misconfigured.* Policy is version-controlled, reviewed and covered by tests.

## Revisit triggers

- Model providers ship verifiable, standardised defences against prompt injection with published, independently tested robustness.
- Analysts approve more than 95% of a given containment type unchanged for a quarter. That would justify pre-authorizing that narrow case, not removing the executor.

## Implementation notes

`src/triage_harness/core/executor.py`, `core/loop.py`, `core/policy.py`. The loop's harness rules are in `core/loop.py::HARNESS_RULES`.

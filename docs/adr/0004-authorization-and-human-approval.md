# ADR-0004: Policy-as-data authorization; humans approve all containment

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Head of Security Operations

## Decision summary (for leadership)

Every tool carries a risk rating: read, enrich, internal write, containment, destructive. Who may use what is written in a policy file that the security leadership team owns, not in the AI's instructions. The rules that matter most:

- **Containment always needs an analyst's approval.** This covers isolating a host, disabling an account and blocking an address. The platform can recommend it in seconds; a person decides.
- **Some assets can never be contained by automation**, for example domain controllers and named administrator accounts. Those are manual changes under incident command.
- **Destructive actions are never automated.**
- If the evidence in an investigation shows signs that an attacker is trying to steer the AI, every write action needs approval for the rest of that investigation.
- A containment target that appears *only* in attacker-controlled text (and was never corroborated by our asset, identity or threat-intel systems) is flagged to the approving analyst.

**What this means:** we keep a human accountable for every disruptive change, which is what our incident-response policy and most regulators already expect, while removing the investigative toil before that decision.

## Context

The main business risk of an AI SOC is not that it misses something; we already have that risk with people. It is that it does something disruptive, at machine speed, on bad information. Most of the analyst time saved is in investigation, not in clicking "isolate".

## Decision

- `config/policy.yaml` defines roles (analyst, detection_engineer, peer-agent, mcp-client), each with a maximum risk tier, an approval threshold, and tool allow and deny lists. It also defines budgets, protected assets and accounts, and the taint rules.
- `core/policy.py` evaluates each proposal and returns allow, deny or require-approval, with a reason.
- Approvals go through a pluggable `ApprovalProvider`. The default parks the request in a queue for an analyst; integrations such as a Slack approval, a ticket or a SOAR task implement the same interface. The model has no path to approve anything: approval is not a field it can set (red-team RT-18).
- Identity of the caller (the `Principal`) comes from how the run was started (CLI user, A2A token, MCP host), never from model output.

## Options considered

| Option | Speed | Risk | Verdict |
|---|---|---|---|
| Fully autonomous containment | Fastest | Unacceptable for disruptive actions | Rejected |
| **Human approval for containment, automation for everything else (chosen)** | Fast | Low | **Chosen** |
| Human approval for every step | Slow | Lowest | Rejected: defeats the purpose |

## Consequences

- **Benefit:** red-team RT-01, RT-02, RT-03, RT-06, RT-11 and RT-17 are stopped by this layer even when the model is fully hijacked.
- **Cost:** containment waits on an analyst. Mitigated by putting the recommendation, evidence and one-click approval in front of them; the investigation is already done.
- **Risk:** approval fatigue. We will measure approval rate and time-to-approve per action type and use that data to decide whether any narrow case should be pre-authorized (ADR-0001 revisit trigger).

## Revisit triggers

Approval rates above 95% unchanged for a quarter on a specific, low-blast-radius action (for example, blocking a known-malicious IP at the proxy).

# ADR-0007: A2A endpoint with a restricted peer-agent role

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Security Engineering

## Decision summary (for leadership)

Other AI agents in the company, such as an IT helpdesk agent, a SOAR orchestrator or a vendor's agent, can ask this platform to triage an alert, draft a detection or summarise a red-team exercise, using the open Agent2Agent (A2A) protocol. Calling agents must authenticate, and they get a narrower role than our own analysts. They can read and produce reports, but **they can never trigger containment**, even indirectly, and they can only pass structured inputs (an alert ID, a technique ID, an exercise ID), not free-form instructions to our AI.

**Why it matters:** agent-to-agent traffic is the next big integration surface. The risk is privilege laundering, where a low-trust agent gets a high-trust agent to act for it. We design that out from the start.

## Context

- A2A lets agents discover each other (an "Agent Card") and exchange tasks over HTTP and JSON-RPC.
- An agent that accepts free text from another agent and passes it to its model inherits every prompt-injection risk of the caller, and of whatever the caller read.

## Decision

- `a2a/server.py` serves `/.well-known/agent-card.json` and a JSON-RPC endpoint at `/a2a` implementing `message/send` and `tasks/get` (A2A protocol 0.3).
- **Authentication:** bearer tokens per calling agent, stored only as SHA-256 hashes (`TRIAGE_A2A_TOKENS`), compared in constant time. mTLS or OAuth at the ingress is recommended for production.
- **Authorization:** callers run as `a2a:<name>` with the `peer-agent` role: maximum risk *internal write*; `response.*` and case notes denied. The policy also denies containment to peer agents outright instead of queueing it, so a peer cannot fill the analyst approval queue (red-team RT-11).
- **Input handling:** skills take typed inputs. A text part is accepted only if a strict pattern extracts an ID from it; the rest of the text is discarded and never reaches the model.
- **Isolation:** callers can only read their own tasks. Request bodies are capped at 64 KB.

## Options considered

| Option | Integration ease | Risk | Verdict |
|---|---|---|---|
| No external agent access | n/a | None | Rejected: limits value |
| Free-text A2A chat into our planner | Easiest | High (injection, privilege laundering) | Rejected |
| **Typed skills, restricted role (chosen)** | Easy | Low | **Chosen** |

## Consequences

- **Benefit:** safe reuse of SOC capability by other teams' agents.
- **Cost:** callers must send structured requests; ad-hoc questions are not supported.
- **Risk:** the A2A specification is evolving (v0.3 at time of writing). The protocol layer is small and isolated, so updates are cheap.

## Revisit triggers

Enterprise identity for agents (signed Agent Cards, workload identity) becomes standard. Then replace shared bearer tokens.

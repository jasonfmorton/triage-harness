# Architecture

```mermaid
flowchart LR
  subgraph Callers
    CLI[CLI / analyst]
    MCP[MCP hosts<br/>role: mcp-client]
    A2A[Peer agents via A2A<br/>role: peer-agent]
  end

  subgraph Harness["Harness (core/loop.py)"]
    WF[Workflow<br/>triage · detection · advsim]
    LOOP[Plan → act → observe loop]
    CHECK[Final-answer checks<br/>grounding · KB · recompute]
  end

  subgraph Gateway["Model gateway (gateway/)"]
    R{Route + fallback<br/>redaction · accounting}
    C1[Claude API<br/>commercial]
    C2[Claude on Vertex / Bedrock<br/>our tenancy]
    C3[Open-weight on vLLM<br/>our GPUs]
    B[Deterministic baseline]
  end

  subgraph Executor["Executor (core/executor.py)"]
    V[Validate typed args]
    P[Policy: role · risk · budget<br/>protected assets · taint]
    AP[Human approval]
    T[Tool handlers]
    AU[(Hash-chained<br/>audit log)]
  end

  subgraph Knowledge["Retrieval & memory"]
    ATT[ATT&CK]
    RB[Runbooks]
    CM[(Case memory<br/>confirmed-only recall)]
  end

  CLI --> WF
  A2A -->|typed skill input| WF
  MCP -->|tool call| V
  WF --> LOOP
  LOOP -->|PlanRequest| R
  R --> C1 & C2 & C3 & B
  R -->|Plan JSON| LOOP
  LOOP -->|ActionProposal| V --> P
  P -->|allow| T
  P -->|approval| AP --> T
  P -->|deny| AU
  T --> AU
  T --> Knowledge
  T -->|fenced observation| LOOP
  LOOP --> CHECK
```

## Request lifecycle (triage example)

1. A caller starts `triage` for `ALERT-1005` as a principal (analyst, `a2a:<name>` or `mcp-client`).
2. The harness builds a system prompt: harness rules, workflow instructions, tool catalog and output schema. It also builds a JSON schema for the plan: a closed union of this workflow's tools.
3. The gateway sends the request down the route's chain, redacting secrets for external and tenant boundaries, and returns a validated `Plan`.
4. The executor processes each proposed action. It checks scope, validates arguments, applies the policy decision, gets approval if needed, runs the handler, and writes an audit record. Outputs of `returns_untrusted` tools are fenced and scanned for manipulation patterns; tokens are recorded as trusted or untrusted for target corroboration.
5. Observations go back to the planner. The loop repeats until `done` or the budget is spent.
6. The final answer is validated. Citations must name real, successful actions; ATT&CK IDs must exist; workflow-specific checks apply (no benign close under manipulation, recomputed metrics and counts). Failures go back to the planner as problems to fix.
7. On completion, triage writes a **quarantined** case to memory. It becomes precedent only after analyst confirmation.

## Trust boundaries

| Boundary | Control |
|---|---|
| Untrusted data → model | Fencing, injection flagging, harness notice, rules in system prompt |
| Model → tools | Typed schema, workflow allowlist, role policy, budgets, approvals, protected assets, taint check |
| Model → final report | Citation grounding, KB validation, independent recomputation |
| Our network → model provider | Gateway redaction; route choice by data classification |
| Peer agent → us | Bearer auth, typed skills, `peer-agent` role (no containment) |
| MCP host → tools | Role-filtered advertisement, executor policy, audit |
| Registry changes | Pinned manifest hashes in CI |
| After the fact | Hash-chained audit log, OpenTelemetry traces |

## Swapping fixtures for real systems

Tool handlers in `tools/soc.py` read the synthetic world in `data/`. To connect a real SIEM, EDR or CMDB, replace the handler bodies. Schemas, risk tiers, policy, evals and the red-team suite stay the same. Each connector needs its own review for query escaping and service-account scope (red-team R-7).

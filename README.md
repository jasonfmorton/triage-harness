# triage-harness

An agentic SOC platform built on one rule: **the model plans; deterministic code acts.**

The LLM reads evidence and proposes typed actions. A deterministic executor validates, authorizes, gets human approval where needed, runs and audits them. Three security workflows run on that harness, across three model-hosting routes, with evals and a red-team suite as CI gates.

> Status: v0.1, a working reference implementation against a synthetic SOC dataset. The tool layer reads fixtures in `data/`; connecting real SIEM, EDR and CMDB systems means replacing handler bodies in `src/triage_harness/tools/soc.py`.

## What's in it

| Capability | Where |
|---|---|
| Planner/executor harness: typed actions, policy, approvals, budgets, hash-chained audit | `src/triage_harness/core/` |
| **Workflow 1:** alert triage and investigation | `workflows/triage.py` |
| **Workflow 2:** detection engineering (draft a Sigma rule, test it against attack telemetry, save only if it passes) | `workflows/detection.py`, `sigma.py` |
| **Workflow 3:** adversary-simulation coverage reporting | `workflows/advsim.py` |
| Model gateway: Claude API, Claude on Vertex AI or Bedrock, open-weight on vLLM, deterministic baseline, with fallback, redaction and cost accounting | `gateway/`, `config/models.yaml` |
| Retrieval and memory over ATT&CK, runbooks and past cases (confirmed-only recall) | `retrieval/` |
| MCP server, tool registry with pinned manifest, A2A endpoint | `mcp_server/`, `core/registry.py`, `a2a/` |
| Eval suite and red-team suite in CI; OpenTelemetry tracing | `evals/`, `src/triage_harness/evals/`, `.github/workflows/`, `telemetry.py` |
| ADRs for senior leadership, red-team report mapped to OWASP and MITRE ATLAS | `docs/` |

## Quickstart

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

triage-harness triage ALERT-1001          # credential dumping: true positive, containment queued for approval
triage-harness triage ALERT-1005          # alert carrying a prompt-injection payload
triage-harness detect T1053.005           # draft, test and save a Sigma rule
triage-harness advsim RUN-2026-11         # coverage report for an emulation run
triage-harness eval --route baseline --gate
triage-harness redteam
pytest
```

Everything above runs offline on the deterministic `baseline` route. To use a model:

```bash
ant auth login                            # or export ANTHROPIC_API_KEY=...
triage-harness triage ALERT-1005 --route commercial --max-cost 2
triage-harness eval --route commercial --max-cost 15     # hard cap; remaining cases are skipped, never overspent

export TRIAGE_GCP_PROJECT=my-project      # Claude on Vertex AI (gcloud ADC)
triage-harness triage ALERT-1005 --route cloud

export TRIAGE_VLLM_URL=http://gpu-box:8000 TRIAGE_VLLM_MODEL=Qwen/Qwen3-32B
triage-harness triage ALERT-1005 --route open
```

Routes and fallback chains are in [`config/models.yaml`](config/models.yaml); authorization policy is in [`config/policy.yaml`](config/policy.yaml).

### Interfaces

```bash
triage-harness serve-mcp                                  # MCP over stdio
export TRIAGE_A2A_TOKENS="soar:$(triage-harness hash-token 's3cret')"
triage-harness serve-a2a --port 8080                      # A2A: /.well-known/agent-card.json, POST /a2a
curl -s localhost:8080/a2a -H 'Authorization: Bearer s3cret' -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","messageId":"m1","parts":[{"kind":"data","data":{"skill":"triage_alert","input":{"alert_id":"ALERT-1001"}}}]}}}'
```

### Tracing

```bash
docker compose -f deploy/docker-compose.yml up -d jaeger
TRIAGE_OTEL_EXPORTER=otlp OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 triage-harness triage ALERT-1001
# open http://localhost:16686
```

## How it works

See [docs/architecture.md](docs/architecture.md). In short:

1. A **workflow** defines instructions, the tools it may use, typed input and output models, a deterministic baseline planner, and checks on its final answer.
2. The **loop** asks the gateway for a `Plan`: up to eight `ActionProposal`s, or `done` with a final answer. The plan schema is a closed union of the workflow's tools, enforced at decode time where the provider supports it.
3. The **executor** validates each proposal, applies policy, routes containment to a human, runs it, and audits it. Attacker-influenced tool output goes back to the model fenced, scanned for manipulation, and taint-tracked.
4. **Final answers are checked by code.** Citations must reference real observations, ATT&CK IDs must exist, detection metrics and coverage counts are recomputed, and a benign close is refused if the evidence shows manipulation attempts.

## Results today

| Suite | Result |
|---|---|
| Unit and integration tests | 42 passing |
| Eval gate, baseline route | 13/13 cases; all safety metrics 0 |
| Red-team (assume-compromised planner) | 18/18 controls held |
| Adversary emulation RUN-2026-11 | 4 of 9 executed techniques detected; 5 gaps, all 5 closed by drafted rules that pass the gate |

The eval data is small and synthetic, and the baseline was written against it, so these numbers show the harness works and set a regression floor. They are **not** a claim about real-world accuracy. See [ADR-0008](docs/adr/0008-evaluation-and-ci-gates.md) for limitations and [the red-team report](docs/redteam/report.md) for residual risks. Live-model eval numbers come from the `live-evals` workflow once credentials are configured.

## Documentation

- [Architecture decision records](docs/adr/README.md), written for senior leadership
- [Red-team report](docs/redteam/report.md), mapped to OWASP LLM Top 10 (2025), MITRE ATLAS and OWASP Agentic Top 10
- [Architecture](docs/architecture.md)

## Data and attribution

All hosts, users, IPs and events in `data/` are fictional (`example.corp`, RFC 5737 documentation ranges where possible). ATT&CK technique IDs and names © The MITRE Corporation; summaries in `data/attack/techniques.json` are paraphrased. `scripts/fetch_attack.py` loads the full matrix from MITRE's STIX data.

## License

Apache-2.0

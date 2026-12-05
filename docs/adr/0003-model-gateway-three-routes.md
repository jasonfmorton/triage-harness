# ADR-0003: One model gateway, three hosting routes

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Security Engineering, with Procurement and Data Protection

## Decision summary (for leadership)

All model calls go through one internal gateway that can send the same workflow to three kinds of model:

1. **Commercial API:** Claude via Anthropic's API. Best capability, fastest to start, data leaves our network under the vendor's contractual terms.
2. **Our cloud tenancy:** the same model family hosted inside our Google Cloud (Vertex AI) or AWS (Bedrock) account. Data stays inside our existing cloud boundary and region, and spend counts against existing cloud commitments.
3. **Self-hosted open-weight model:** served on our own GPUs with vLLM. Data never leaves our network, and the cost is fixed infrastructure rather than per-call fees. Capability is lower, so it is the route for the most sensitive data and for resilience.

Because the safety controls live outside the model (ADR-0001), switching routes is a configuration change, not a re-certification. The eval suite (ADR-0008) tells us, with numbers, what quality we give up on each route.

## Context

- Model capability, price and vendor terms change every few months. Hard-wiring one vendor creates commercial and continuity risk.
- Some telemetry (insider investigations, regulated data, M&A) may not be allowed to leave our network at all.
- Providers sometimes decline security-related requests or have outages. A SOC tool cannot simply stop.

## Decision

- `gateway/router.py` exposes one call, `plan(request, route)`. Routes are ordered fallback chains in `config/models.yaml`:
  - `commercial: [commercial, cloud]`
  - `cloud: [cloud, commercial]`
  - `open: [open]`. No external fallback, by design: if data is classified for the open route, it must never fail over to an external provider.
  - `baseline: [baseline]`, the deterministic planner, which needs no model.
- The gateway owns cross-cutting concerns so workflows do not have to:
  - **Fallback** on errors, refusals or unparseable output. On the Claude API we also enable server-side refusal fallback.
  - **Redaction** of secrets before a prompt crosses an external or tenant boundary. Internal routes are not redacted, because the content never leaves.
  - **Accounting** of tokens, cost and latency per call, for chargeback and evals. Every attempt is billed, including server-side fallback attempts reported in `usage.iterations`, and unknown models are priced at the highest known rate.
  - **Hard spend caps** (`--max-cost`). Before each call the gateway adds that call's worst-case cost (full output allowance plus a possible fallback attempt) to spend so far, and refuses the call if the total could pass the cap. Spend therefore cannot exceed the cap.
  - **Tracing** with OpenTelemetry GenAI attributes (ADR-0009).
- Defaults: `claude-opus-5-5` at high effort on the commercial and cloud routes; an open-weight model of the operator's choice on vLLM (default `Qwen/Qwen3-32B`), with guided JSON decoding.

## Options considered

| Option | Capability | Data control | Lock-in | Cost profile | Verdict |
|---|---|---|---|---|---|
| Single commercial API | Highest | Contractual only | High | Per token | Rejected as sole route |
| Single self-hosted model | Lower | Full | Low | Fixed GPU cost | Rejected as sole route |
| Third-party "LLM router" SaaS | Varies | Adds another processor of our data | Medium | Per token + fee | Rejected: adds a data processor for little gain |
| **Thin in-house gateway, three routes (chosen)** | Choice per workflow | Matched to data class | Low | Mix | **Chosen** |

## Consequences

- **Benefit:** we can route by data classification. Default is commercial; regulated cases go to cloud or open.
- **Benefit:** leverage in vendor negotiations, and continuity if a provider has an outage or changes terms.
- **Cost:** three routes to evaluate and keep current. The live-evals CI job runs nightly on each route that has credentials.
- **Cost:** the open-weight route needs GPU capacity and an owner. A 30B-class model needs roughly one 80 GB GPU for production latency.
- **Risk:** quality differs by route. Model routes must meet the gate in `evals/thresholds.yaml`; a route that falls below it is not used for that workflow.

## Revisit triggers

- One route is consistently at least 10 points better on evals at similar cost. Then simplify.
- Data-protection rules change what may go to which route.
- The open-weight route's quality reaches parity with the commercial route. Then shift volume to fixed cost.

## Implementation notes

`gateway/providers.py` (AnthropicProvider, CloudClaudeProvider, VLLMProvider, BaselineProvider), `gateway/router.py`, `config/models.yaml`. Credentials: `ANTHROPIC_API_KEY` or `ant auth login`; GCP ADC with `TRIAGE_GCP_PROJECT`; `TRIAGE_VLLM_URL`/`TRIAGE_VLLM_MODEL`.

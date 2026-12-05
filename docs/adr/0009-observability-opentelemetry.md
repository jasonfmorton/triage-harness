# ADR-0009: OpenTelemetry tracing, no prompt content by default

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Security Engineering, with Platform Engineering

## Decision summary (for leadership)

Every investigation produces a trace: which model was asked what kind of question, how long it took, how many tokens it cost, which tools ran, what the policy decided and why. We use OpenTelemetry, the industry standard, so traces go to whatever monitoring tool we already run (Datadog, Grafana, Honeycomb, Cloud Trace) with no lock-in.

We deliberately **do not record prompt and response text in traces by default**. Alerts contain usernames, hostnames and sometimes credentials, and monitoring systems are rarely governed like case data. The full record of what was decided lives in the tamper-evident audit log; traces carry the operational metadata.

## Decision

- `telemetry.py` configures the tracer provider: console, OTLP, or an in-memory exporter for tests.
- Span model:
  - `triage.workflow.run`, one per run: workflow, route, principal, status, step count, token totals.
  - `chat <model>`, one per model call, using OpenTelemetry GenAI semantic-convention attributes: `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens`, finish reasons, plus `triage.cost_usd` and `triage.boundary`.
  - `triage.tool.execute` and `triage.policy.decide`: tool, risk tier, decision, rule, status.
- Prompt and response content is recorded only when `TRIAGE_TRACE_CONTENT=1` is set, for debugging in non-production environments.
- `deploy/docker-compose.yml` runs Jaeger locally for development.

## Consequences

- **Benefit:** cost per alert, latency per route, and policy-denial rates become dashboards, not guesses.
- **Benefit:** the GenAI conventions mean vendor dashboards for LLM observability work without custom mapping.
- **Cost:** debugging a bad model answer needs the audit log or a content-enabled trace in staging.
- **Risk:** the GenAI semantic conventions are still marked experimental and attribute names may change. Our attributes are set in one place (`gateway/router.py::_call`).

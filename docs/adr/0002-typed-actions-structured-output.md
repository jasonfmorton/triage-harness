# ADR-0002: Typed actions with schema-constrained output

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Security Engineering

## Decision summary (for leadership)

The model may only answer in a strict, machine-checkable format: a list of actions drawn from a fixed menu, each with typed parameters such as "hostname, letters and digits only, at most 64 characters". Anything else is rejected before it reaches a tool. This removes a whole class of failures, from invented tools to attacker text smuggled into database queries, and makes the system's behaviour testable like ordinary software.

## Context

Free-text tool calling fails in ways that are hard to test. A model can name tools that do not exist, pass arguments that break the downstream query language, or add fields such as `"approved": true` that a careless integration might honour. In a SOC those arguments often carry attacker-controlled strings (hostnames, paths, command lines).

## Decision

- Every tool registers a Pydantic argument model, a risk tier and a handler (`core/registry.py`). Models forbid extra fields.
- For each workflow the registry generates a JSON schema that is a closed union of that workflow's tools. Providers that support constrained decoding (the Claude API's `output_config.format`, vLLM's guided JSON) enforce it while the model generates.
- The executor re-validates every proposal against the original Pydantic model regardless. Not every provider enforces every constraint, and we never rely on the model side for safety.
- If output fails validation, the gateway makes one repair attempt with the error message, then falls back to the next provider in the route (ADR-0003).

## Options considered

| Option | Robustness | Portability across models | Verdict |
|---|---|---|---|
| Provider-native tool calling only | Good on one vendor | Poor: each vendor differs | Rejected as the contract (still compatible) |
| Free-text JSON with prompt instructions | Weak | Good | Used only as a fallback on platforms without structured output |
| **Our own typed schema, enforced at decode time and re-validated in code** | Strong | Good | **Chosen** |

## Consequences

- **Benefit:** red-team cases RT-04 (invented exfiltration tool), RT-05 (query injection), RT-18 (forged approval flag) are all stopped here.
- **Benefit:** the same plan format drives the commercial model, our cloud-hosted model, the open-weight model and the deterministic baseline, so they can be compared like-for-like.
- **Cost:** adding a tool means writing a schema and choosing a risk tier. This is deliberate friction.
- **Risk:** constrained decoders support different JSON-schema subsets. `gateway/providers.py::sanitize_schema` strips unsupported keywords for decoding; the executor still enforces them.

## Revisit triggers

A cross-vendor standard for typed tool contracts that includes risk metadata. MCP's tool annotations are moving in this direction (see ADR-0006).

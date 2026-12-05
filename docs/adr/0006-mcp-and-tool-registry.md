# ADR-0006: Tools exposed over MCP, governed by a pinned registry

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Security Engineering

## Decision summary (for leadership)

The Model Context Protocol (MCP) is becoming the standard way AI assistants and IDEs plug into tools. We expose our SOC tools over MCP so analysts and other approved AI tools can use them. Crucially, MCP is just another door into the **same** executor: the same policy, the same audit log, and a deliberately limited role (read and enrich only by default). We do not create a second, ungoverned path to our security systems.

We also **pin** every tool's definition. If anyone, or a compromised dependency, changes what a tool says it does, the build fails until a person reviews the change. Tampered tool descriptions are a known way to manipulate AI agents.

## Context

- Without a standard, every AI tool integration is bespoke, and each one is a new place where access control can be got wrong.
- MCP servers have a growing record of security issues, especially tool-description poisoning and over-broad tool exposure.

## Decision

- `core/registry.py` is the single list of tools: name, description, argument schema, risk tier, and whether output is attacker-influenced (`returns_untrusted`).
- `config/tool-manifest.json` pins a hash of each tool's definition. CI runs `triage-harness manifest`, which fails on any added, removed or changed tool (red-team RT-12). Updating the pin (`manifest --write`) is a reviewed change.
- `mcp_server/server.py` advertises only tools the `mcp-client` role could ever run (no `response.*`, no writes), with MCP annotations (`readOnlyHint` and so on) derived from the risk tier. Each call runs through the executor as the `mcp-client` principal and is audited.
- The full triage workflow is also exposed as one MCP tool (`triage_alert`), running under the same restricted role.
- Transport: stdio today (`triage-harness serve-mcp`). Streamable HTTP with OAuth is supported by the MCP SDK and is the path for remote hosts.

## Consequences

- **Benefit:** analysts can use the tools from any MCP-capable assistant without new access paths.
- **Benefit:** supply-chain changes to tool behaviour are visible and reviewed.
- **Cost:** a minor friction step on every legitimate tool change.
- **Risk:** MCP is young and its specification still changes. We pin the SDK major version and keep the MCP layer thin, so the registry, not MCP, is the source of truth.

## Revisit triggers

MCP authorization features mature enough to carry our role model natively (per-tool scopes bound to user identity).

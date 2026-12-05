# Architecture decision records

Each ADR records one significant choice: what we decided, why, what it costs, what could go wrong, and what would make us change our minds. They are written so a CISO, CIO or head of security operations can read the first section of each and know what they are signing up for. Technical detail sits lower down in each record.

| # | Decision | Status | One-line rationale |
|---|---|---|---|
| [0001](0001-model-plans-code-acts.md) | The model plans; deterministic code acts | Accepted | Contain the blast radius of a wrong or manipulated model |
| [0002](0002-typed-actions-structured-output.md) | Typed actions with schema-constrained output | Accepted | Malformed or invented actions are rejected before they run |
| [0003](0003-model-gateway-three-routes.md) | One gateway, three hosting routes (commercial API, our cloud, self-hosted open-weight) | Accepted | Avoid lock-in; match data sensitivity to hosting |
| [0004](0004-authorization-and-human-approval.md) | Policy-as-data authorization; humans approve all containment | Accepted | Automation speeds investigation; people own disruptive change |
| [0005](0005-retrieval-and-memory.md) | Lexical retrieval first; memory only from analyst-confirmed cases | Accepted | Explainable recall; resistant to memory poisoning |
| [0006](0006-mcp-and-tool-registry.md) | Tools exposed over MCP, governed by a pinned registry | Accepted | Interoperate with AI tooling without a second, ungoverned path |
| [0007](0007-a2a-interop.md) | A2A endpoint with a restricted peer-agent role | Accepted | Let other agents use us without inheriting our privileges |
| [0008](0008-evaluation-and-ci-gates.md) | Evals and red-team in CI as release gates | Accepted | Model changes are software changes; they need regression tests |
| [0009](0009-observability-opentelemetry.md) | OpenTelemetry tracing, no prompt content by default | Accepted | Vendor-neutral visibility without creating a new sensitive data store |
| [0010](0010-detection-as-code-sigma.md) | Sigma detection-as-code with a test-before-save gate | Accepted | Portable rules; the AI drafts, evidence decides, humans deploy |

Format: Status, Decision summary for leadership, Context, Decision, Options considered, Consequences (benefits, costs, risks), Revisit triggers, Implementation notes.

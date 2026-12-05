# ADR-0005: Lexical retrieval first; memory only from analyst-confirmed cases

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Security Engineering

## Decision summary (for leadership)

The platform looks things up in three places: the MITRE ATT&CK knowledge base, our own runbooks, and past cases. We use a simple, explainable keyword-ranking method (BM25) rather than an AI embedding index for now, because security text is full of exact identifiers where keyword match works best and is easy to audit.

The more important decision is about **memory**. The platform records every case it works, but a past case is only used as precedent once an analyst has confirmed the verdict. Otherwise an attacker who once tricked the system into closing their activity as "benign" could teach it to keep doing so.

## Context

- Analysts rely on precedent ("we saw this exact thing in September; it was SCCM"). An AI that remembers is more useful, and also a new target: memory poisoning is an emerging attack on agent systems.
- Retrieval quality matters less than retrieval *trust*. A wrong runbook is a training issue; a poisoned precedent is a security issue.

## Decision

- **Knowledge sources** (`retrieval/knowledge.py`):
  - *ATT&CK:* a curated subset ships with the repo for offline tests; `scripts/fetch_attack.py` loads the full Enterprise matrix from MITRE's STIX data.
  - *Runbooks:* Markdown files in the repo, reviewed like code.
  - *Case memory:* SQLite store. Cases written by the platform are stored with `confirmed_by = null` and are **not** returned by search until an analyst confirms them.
- **Index:** BM25 with tokenisation tuned for security strings (it splits `comsvcs.dll` and keeps `T1003.001` whole). The `Retriever` interface lets us add an embedding or hybrid index without touching workflows.
- Retrieved content carries provenance (`source`, `trusted`), so the model and the reviewer can tell a confirmed precedent from a suggestion.

## Options considered

| Option | Quality on security text | Explainability | Ops cost | Verdict |
|---|---|---|---|---|
| **BM25 lexical (chosen for v1)** | Strong on IDs and binaries, weaker on paraphrase | High | None | **Chosen** |
| Vector embeddings | Better on paraphrase | Low | Embedding model plus vector DB | Deferred |
| Hybrid (BM25 + vectors) | Best | Medium | Highest | Target once case volume justifies it |
| Memory without a confirmation gate | Same | Same | Same | Rejected: memory-poisoning risk (RT-10) |

## Consequences

- **Benefit:** no extra infrastructure; deterministic and testable; poisoning-resistant memory.
- **Cost:** precedent only appears after analysts confirm cases. That needs a "confirm" step in the case UI, which is cheap and good hygiene anyway.
- **Risk:** keyword retrieval misses paraphrased precedent. We will measure retrieval hit rate in evals as case memory grows, and move to hybrid when recall falls below target.

## Revisit triggers

More than about 5,000 confirmed cases, or eval evidence that missed precedent is changing verdicts.

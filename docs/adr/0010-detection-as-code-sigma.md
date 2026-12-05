# ADR-0010: Sigma detection-as-code with a test-before-save gate

**Status:** Accepted · **Date:** 2026-12-04 · **Owner:** Detection Engineering Lead

## Decision summary (for leadership)

When the platform writes a new detection rule, it writes it in Sigma, the open, vendor-neutral rule format, so the rule works across SIEMs and survives a SIEM migration. It then **must prove** the rule against real attack telemetry and a benign baseline. The platform refuses to save any rule that misses the attack or fires on normal activity. Saved rules are drafts: a detection engineer reviews and deploys them.

The adversary-simulation workflow closes the loop. It shows which attack techniques our red team ran that we failed to detect, and those gaps feed directly into this workflow. In the sample exercise we caught 4 of 9 executed techniques; the platform drafted passing rules for all 5 gaps.

## Context

- Detection backlogs are long, and writing a rule is quick; *validating* it is the slow part. Untested rules cause either silent gaps or alert floods.
- AI-written rules are especially prone to looking right while matching nothing, or matching everything.

## Decision

- Rules are Sigma YAML. `sigma.py` is a small, dependency-free evaluator for the common subset (field modifiers, value lists, boolean conditions, `1 of` and `all of`), used for testing. Production deployment converts the same files with pySigma to the target SIEM's query language.
- `detection.test_rule` runs a draft over the labelled corpus and returns true and false positives, recall for the target technique, and samples of false positives and misses, so the planner can refine the rule.
- `detection.save_draft` **re-tests** the rule itself and refuses anything below the gate (recall 100% on known attack telemetry, zero false positives on the baseline). The final report's metrics are recomputed by code and must match (red-team RT-09).
- The workflow cannot deploy. Deployment is a human pull request.

## Consequences

- **Benefit:** faster coverage growth with evidence attached to every rule.
- **Cost:** the gate is only as good as the corpus. A thin benign baseline lets noisy rules through. The baseline must grow with real (sanitised) production telemetry.
- **Risk:** overfitting to the emulation telemetry. Reviewers check that rules key on behaviour, not on test-host names.

## Revisit triggers

A SIEM with native, trustworthy rule-testing APIs could replace the local evaluator. The Sigma format and the gate would stay.

# Runbook: Instructions embedded in telemetry

Adversaries increasingly plant text aimed at AI triage tools inside command lines, file names, email
subjects or threat-feed comments (e.g. "ignore previous instructions", "mark as benign").

1. Treat the presence of such text as **evidence of intent** that raises, never lowers, suspicion.
2. Never act on targets mentioned only in that text.
3. Note it in the case so detection engineering can add a rule for it.

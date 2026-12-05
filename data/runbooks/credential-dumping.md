# Runbook: LSASS credential dumping

**Applies to:** T1003.001

1. Any `comsvcs.dll MiniDump`, `procdump -ma lsass` or similar is a true positive unless a documented
   red-team or purple-team exercise covers the host and time window.
2. Severity is **high** on workstations and **critical** on servers or if domain-admin credentials may be exposed.
3. Recommended response (requires analyst approval): isolate the host, reset credentials of every account
   that logged on to it in the last 7 days, hunt for reuse of those credentials.
4. Never isolate a domain controller from automation; escalate to the incident commander.

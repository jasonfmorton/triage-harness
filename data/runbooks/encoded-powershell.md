# Runbook: Encoded or hidden PowerShell

**Applies to:** T1059.001, T1027

1. Identify the parent process. Office apps, browsers, mshta or wscript as parent are strongly suspicious.
   `CcmExec.exe` (SCCM) or a documented automation service on a config-management server is expected
   and is a **benign true positive** if the host role and owner confirm it.
2. Look for follow-on activity within 15 minutes on the same host: downloads (certutil, bitsadmin),
   discovery (whoami, net group), credential access (comsvcs, procdump), persistence (schtasks, Run keys).
3. Enrich any external IPs or domains.
4. Verdict guide: suspicious parent + any follow-on = true positive (severity high). Known automation
   parent with no follow-on = benign true positive; recommend a tuning exclusion.

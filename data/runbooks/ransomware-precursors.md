# Runbook: Ransomware precursors (inhibit recovery)

**Applies to:** T1490, T1486

1. `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit ... recoveryenabled no` within minutes of each
   other are a true positive with **critical** severity.
2. Check the account: service accounts with interactive process creation are an anomaly.
3. Recommended response (requires approval): isolate the server, disable the account, page the IR lead.
4. Time matters: encryption typically follows within the hour.

# Runbook: Remote execution via WMI

**Applies to:** T1047, T1021.002

1. `wmic /node:<host> process call create` from a non-admin user's workstation is a true positive
   unless IT change records cover it.
2. Check whether the user has admin rights on the destination; developers normally do not.
3. Copying binaries over admin shares (`\\host\c$`) alongside it strengthens the verdict.

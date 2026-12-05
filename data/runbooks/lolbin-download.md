# Runbook: LOLBin download / proxy execution

**Applies to:** T1105, T1218.005, T1218.011

1. `certutil -urlcache` / `-decode`, `mshta http...`, `rundll32 javascript:` are suspicious.
   `certutil -hashfile` is a checksum and is a **false positive** for download rules.
2. Enrich the destination. Malicious or newly seen infrastructure = true positive.
3. mshta launched by Outlook or Word loading a remote HTA is a phishing execution chain: true positive, high.

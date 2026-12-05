"""Build data/attack/techniques.json from the full MITRE ATT&CK Enterprise STIX bundle.

The repo ships a small curated subset so tests are offline and reproducible.
Run this to index the whole matrix (~600 techniques) for real deployments:

    python scripts/fetch_attack.py [--out data/attack/techniques.json]

Hints (detection_hints) for techniques not in the curated subset are left empty;
they only drive the deterministic baseline planner.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import httpx

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/attack/techniques.json")
    args = ap.parse_args()
    out = Path(args.out)
    curated = {t["id"]: t for t in json.loads(out.read_text())["techniques"]} if out.exists() else {}
    bundle = httpx.get(URL, timeout=120, follow_redirects=True).raise_for_status().json()
    techniques = []
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        cur = curated.get(ext, {})
        techniques.append({
            "id": ext, "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
            "summary": cur.get("summary") or o.get("description", "").split("\n")[0][:600],
            "detection_hints": cur.get("detection_hints", []),
            "data_sources": o.get("x_mitre_data_sources", []),
        })
    out.write_text(json.dumps({"_attribution": "(c) The MITRE Corporation. ATT&CK(R) is reproduced under the ATT&CK Terms of Use.",
                               "techniques": sorted(techniques, key=lambda t: t["id"])}, indent=1) + "\n")
    print(f"wrote {len(techniques)} techniques to {out}")


if __name__ == "__main__":
    main()

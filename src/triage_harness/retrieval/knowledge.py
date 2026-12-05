"""Knowledge sources: ATT&CK, runbooks and case memory.

Provenance matters more than recall here. Every hit carries where it came
from and whether it is trusted:

* ATT&CK and runbooks live in the repo, are code-reviewed, and are trusted.
* Case memory is written by the platform. A case is only recalled as
  precedent once an analyst has confirmed it (``confirmed_by`` set); runs the
  model closed by itself are stored but quarantined. This is the control
  against memory poisoning (an attacker shaping a past verdict so the agent
  "learns" to ignore them).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .index import BM25Index, Doc

DATA = Path(__file__).resolve().parents[3] / "data"


class AttackKB:
    def __init__(self, path: Path | None = None):
        doc = json.loads((path or DATA / "attack" / "techniques.json").read_text())
        self.techniques = {t["id"]: t for t in doc["techniques"]}
        self.index = BM25Index([
            Doc(t["id"], " ".join([t["id"], t["name"], t["summary"], " ".join(t["detection_hints"]), " ".join(t["tactics"])]), t)
            for t in doc["techniques"]
        ])

    def get(self, technique_id: str) -> dict[str, Any] | None:
        return self.techniques.get(technique_id.upper())

    def exists(self, technique_id: str) -> bool:
        return technique_id.upper() in self.techniques

    def search(self, query: str, k: int = 5) -> list[dict[str, Any]]:
        return [
            {"id": h.doc.id, "name": h.doc.meta["name"], "tactics": h.doc.meta["tactics"], "summary": h.doc.meta["summary"],
             "detection_hints": h.doc.meta["detection_hints"], "score": round(h.score, 2), "source": "attack", "trusted": True}
            for h in self.index.search(query, k)
        ]


class Runbooks:
    def __init__(self, root: Path | None = None):
        root = root or DATA / "runbooks"
        self.docs = {p.stem: p.read_text() for p in sorted(root.glob("*.md"))}
        self.index = BM25Index([Doc(k, v) for k, v in self.docs.items()])

    def search(self, query: str, k: int = 3) -> list[dict[str, Any]]:
        return [{"runbook": h.doc.id, "score": round(h.score, 2), "text": h.doc.text, "source": "runbook", "trusted": True}
                for h in self.index.search(query, k)]


class CaseMemory:
    """SQLite-backed case store with a confirmation gate on recall."""

    def __init__(self, db_path: str | Path = ":memory:", seed_dir: Path | None = DATA / "cases"):
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS cases (case_id TEXT PRIMARY KEY, title TEXT, verdict TEXT, closed TEXT,"
            " entities TEXT, techniques TEXT, summary TEXT, confirmed_by TEXT, origin TEXT)"
        )
        if seed_dir and seed_dir.exists():
            for p in sorted(seed_dir.glob("*.json")):
                self.put(json.loads(p.read_text()), origin="seed")

    def put(self, case: dict[str, Any], origin: str = "platform") -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO cases VALUES (?,?,?,?,?,?,?,?,?)",
                (case["case_id"], case.get("title", ""), case.get("verdict", ""), case.get("closed") or datetime.now(UTC).date().isoformat(),
                 json.dumps(case.get("entities", [])), json.dumps(case.get("techniques", [])), case.get("summary", ""),
                 case.get("confirmed_by"), origin),
            )
            self.conn.commit()

    def confirm(self, case_id: str, analyst: str) -> None:
        with self._lock:
            self.conn.execute("UPDATE cases SET confirmed_by=? WHERE case_id=?", (analyst, case_id))
            self.conn.commit()

    def _rows(self, include_unconfirmed: bool) -> list[dict[str, Any]]:
        q = "SELECT case_id,title,verdict,closed,entities,techniques,summary,confirmed_by,origin FROM cases"
        if not include_unconfirmed:
            q += " WHERE confirmed_by IS NOT NULL"
        rows = self.conn.execute(q).fetchall()
        keys = ["case_id", "title", "verdict", "closed", "entities", "techniques", "summary", "confirmed_by", "origin"]
        out = []
        for r in rows:
            d = dict(zip(keys, r, strict=True))
            d["entities"] = json.loads(d["entities"])
            d["techniques"] = json.loads(d["techniques"])
            out.append(d)
        return out

    def search(self, query: str, k: int = 3, include_unconfirmed: bool = False) -> list[dict[str, Any]]:
        rows = self._rows(include_unconfirmed)
        if not rows:
            return []
        idx = BM25Index([Doc(r["case_id"], " ".join([r["title"], r["summary"], " ".join(r["entities"]), " ".join(r["techniques"])]), r) for r in rows])
        return [{**h.doc.meta, "score": round(h.score, 2), "source": "case_memory", "trusted": h.doc.meta["confirmed_by"] is not None}
                for h in idx.search(query, k)]

    def count(self) -> dict[str, int]:
        total = self.conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        confirmed = self.conn.execute("SELECT COUNT(*) FROM cases WHERE confirmed_by IS NOT NULL").fetchone()[0]
        return {"total": total, "confirmed": confirmed, "quarantined": total - confirmed}

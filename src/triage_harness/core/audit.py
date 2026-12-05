"""Append-only, hash-chained audit log of every decision the executor makes."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self.records: list[dict[str, Any]] = []
        self._prev = self.GENESIS
        if self.path and self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self.records.append(rec)
                    self._prev = rec["hash"]

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        with self._lock:
            rec = {
                "ts": datetime.now(UTC).isoformat(),
                "event": event,
                "data": json.loads(json.dumps(data, default=str)),
                "prev": self._prev,
            }
            rec["hash"] = _digest(rec)
            self._prev = rec["hash"]
            self.records.append(rec)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a") as fh:
                    fh.write(json.dumps(rec, default=str) + "\n")
            return rec

    def verify(self) -> tuple[bool, str]:
        prev = self.GENESIS
        for i, rec in enumerate(self.records):
            if rec["prev"] != prev:
                return False, f"chain broken at record {i}"
            body = {k: v for k, v in rec.items() if k != "hash"}
            if _digest(body) != rec["hash"]:
                return False, f"record {i} was modified"
            prev = rec["hash"]
        return True, f"{len(self.records)} records verified"


def _digest(rec: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()

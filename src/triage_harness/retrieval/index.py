"""BM25 lexical retrieval.

Security text is dense with exact tokens (technique IDs, binary names, command
switches, hostnames) where lexical match beats embeddings, and BM25 is
explainable and needs no model. ``Retriever`` is the seam for adding an
embedding or hybrid index later (see ADR-0005).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Protocol

_TOKEN = re.compile(r"[a-z0-9][a-z0-9._\\-]*")


def tokenize(text: str) -> list[str]:
    toks = _TOKEN.findall(text.lower())
    out = []
    for t in toks:
        out.append(t)
        # also index the pieces of compound tokens (comsvcs.dll -> comsvcs, dll)
        parts = [p for p in re.split(r"[._\\-]", t) if p and p != t]
        out.extend(parts)
    return out


@dataclass
class Doc:
    id: str
    text: str
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Hit:
    doc: Doc
    score: float


class Retriever(Protocol):
    def search(self, query: str, k: int = 5, where: dict[str, Any] | None = None) -> list[Hit]: ...


class BM25Index:
    def __init__(self, docs: list[Doc], k1: float = 1.4, b: float = 0.75):
        self.docs = docs
        self.k1, self.b = k1, b
        self.tf = [Counter(tokenize(d.text)) for d in docs]
        self.len = [sum(c.values()) for c in self.tf]
        self.avg = (sum(self.len) / len(self.len)) if docs else 0.0
        df: Counter[str] = Counter()
        for c in self.tf:
            df.update(c.keys())
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def search(self, query: str, k: int = 5, where: dict[str, Any] | None = None) -> list[Hit]:
        q = set(tokenize(query))
        hits: list[Hit] = []
        for i, doc in enumerate(self.docs):
            if where and any(doc.meta.get(key) != val for key, val in where.items()):
                continue
            tf, dl = self.tf[i], self.len[i]
            s = 0.0
            for t in q:
                f = tf.get(t)
                if not f:
                    continue
                s += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * dl / (self.avg or 1)))
            if s > 0:
                hits.append(Hit(doc, s))
        hits.sort(key=lambda h: -h.score)
        return hits[:k]

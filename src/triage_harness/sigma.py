"""A small, dependency-free Sigma evaluator.

Supports the subset that covers most endpoint process-creation rules:

* field modifiers: contains, startswith, endswith, re, all, cased (default is
  case-insensitive, as in the Sigma spec), plus exact match and ``null``
* value lists (OR, or AND with ``|all``)
* keyword lists (match anywhere in the event)
* conditions: and / or / not, parentheses, ``1 of x*``, ``all of x*``,
  ``1 of them``, ``all of them``
* logsource matching on product / category / service

It is intentionally small and auditable. For production backends use pySigma
to convert the same rule files; the format is the contract, not this engine.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

KNOWN_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "cased", "windash"}
REQUIRED_KEYS = {"title", "logsource", "detection"}


class SigmaError(ValueError):
    pass


@dataclass
class SigmaRule:
    title: str
    logsource: dict[str, str]
    detection: dict[str, Any]
    condition: str
    level: str = "medium"
    tags: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def techniques(self) -> list[str]:
        out = []
        for t in self.tags:
            m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t.lower())
            if m:
                out.append(m.group(1).upper())
        return out


def parse_rule(text: str) -> SigmaRule:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise SigmaError(f"YAML error: {e}") from e
    if not isinstance(doc, dict):
        raise SigmaError("rule must be a YAML mapping")
    missing = REQUIRED_KEYS - set(doc)
    if missing:
        raise SigmaError(f"missing keys: {sorted(missing)}")
    det = doc["detection"]
    if not isinstance(det, dict) or "condition" not in det:
        raise SigmaError("detection must contain a condition")
    cond = det["condition"]
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    selections = {k: v for k, v in det.items() if k != "condition"}
    if not selections:
        raise SigmaError("detection has no selections")
    for name, sel in selections.items():
        _check_selection(name, sel)
    rule = SigmaRule(
        title=str(doc["title"]),
        logsource=dict(doc.get("logsource") or {}),
        detection=selections,
        condition=str(cond),
        level=str(doc.get("level", "medium")),
        tags=list(doc.get("tags") or []),
        raw=doc,
    )
    # dry-run the condition to surface syntax errors at parse time
    _Cond(rule.condition, {k: (lambda e: False) for k in selections}).parse()
    return rule


def _check_selection(name: str, sel: Any) -> None:
    items = sel if isinstance(sel, list) else [sel]
    for item in items:
        if isinstance(item, dict):
            for key in item:
                parts = str(key).split("|")
                bad = [m for m in parts[1:] if m not in KNOWN_MODIFIERS]
                if bad:
                    raise SigmaError(f"{name}: unsupported modifier(s) {bad} on {parts[0]}")
        elif not isinstance(item, (str, int)):
            raise SigmaError(f"{name}: unsupported selection item {item!r}")


# ---------------------------------------------------------------------------
def _match_value(event_val: Any, pattern: Any, mods: list[str]) -> bool:
    if pattern is None:
        return event_val in (None, "")
    if event_val is None:
        return False
    ev = str(event_val)
    pat = str(pattern)
    cased = "cased" in mods
    if "re" in mods:
        return re.search(pat, ev, 0 if cased else re.IGNORECASE) is not None
    if not cased:
        ev, pat = ev.lower(), pat.lower()
    if "windash" in mods:
        ev = ev.replace("/", "-")
        pat = pat.replace("/", "-")
    if "contains" in mods:
        return pat in ev
    if "startswith" in mods:
        return ev.startswith(pat)
    if "endswith" in mods:
        return ev.endswith(pat)
    if "*" in pat or "?" in pat:
        return fnmatch.fnmatchcase(ev, pat)
    return ev == pat


def _match_map(event: dict[str, Any], sel: dict[str, Any]) -> bool:
    for key, patterns in sel.items():
        fname, *mods = str(key).split("|")
        values = patterns if isinstance(patterns, list) else [patterns]
        ev = event.get(fname)
        hits = [_match_value(ev, p, mods) for p in values]
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True


def _match_selection(event: dict[str, Any], sel: Any) -> bool:
    if isinstance(sel, dict):
        return _match_map(event, sel)
    if isinstance(sel, list):
        if all(isinstance(i, dict) for i in sel):
            return any(_match_map(event, i) for i in sel)
        blob = " ".join(str(v) for k, v in event.items() if not k.startswith("_")).lower()
        return any(str(k).lower() in blob for k in sel)
    return str(sel).lower() in " ".join(str(v) for v in event.values()).lower()


class _Cond:
    """Recursive-descent parser for Sigma conditions."""

    TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")

    def __init__(self, text: str, preds: dict[str, Any]):
        self.tokens = [t for t in self.TOKEN.findall(text)]
        joined = "".join(self.tokens)
        if joined.replace(" ", "") != re.sub(r"\s+", "", text):
            raise SigmaError(f"cannot tokenize condition: {text!r}")
        self.preds = preds
        self.i = 0

    def parse(self):
        node = self._or()
        if self.i != len(self.tokens):
            raise SigmaError(f"unexpected token {self.tokens[self.i]!r} in condition")
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise SigmaError("unexpected end of condition")
        self.i += 1
        return tok

    def _or(self):
        left = self._and()
        while (self._peek() or "").lower() == "or":
            self._take()
            right = self._and()
            left = (lambda a, b: lambda e: a(e) or b(e))(left, right)
        return left

    def _and(self):
        left = self._not()
        while (self._peek() or "").lower() == "and":
            self._take()
            right = self._not()
            left = (lambda a, b: lambda e: a(e) and b(e))(left, right)
        return left

    def _not(self):
        if (self._peek() or "").lower() == "not":
            self._take()
            inner = self._not()
            return lambda e: not inner(e)
        return self._atom()

    def _atom(self):
        tok = self._take()
        low = tok.lower()
        if tok == "(":
            node = self._or()
            if self._take() != ")":
                raise SigmaError("missing ')'")
            return node
        if low in ("1", "all") and (self._peek() or "").lower() == "of":
            self._take()
            target = self._take()
            names = list(self.preds) if target.lower() == "them" else fnmatch.filter(list(self.preds), target)
            if not names:
                raise SigmaError(f"'{tok} of {target}' matches no selection")
            fns = [self.preds[n] for n in names]
            return (lambda fs: lambda e: any(f(e) for f in fs))(fns) if low == "1" else (lambda fs: lambda e: all(f(e) for f in fs))(fns)
        if tok not in self.preds:
            raise SigmaError(f"condition references unknown selection {tok!r}")
        return self.preds[tok]


def compile_rule(rule: SigmaRule):
    preds = {name: (lambda s: lambda e: _match_selection(e, s))(sel) for name, sel in rule.detection.items()}
    cond = _Cond(rule.condition, preds).parse()
    ls = {k: str(v).lower() for k, v in rule.logsource.items() if k in ("product", "category", "service")}

    def matches(event: dict[str, Any]) -> bool:
        src = event.get("logsource", {})
        for k, v in ls.items():
            if str(src.get(k, "")).lower() != v:
                return False
        return cond(event)

    return matches


def evaluate(rule_text: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    m = compile_rule(parse_rule(rule_text))
    return [e for e in events if m(e)]

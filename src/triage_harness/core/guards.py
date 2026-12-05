"""Untrusted-content handling.

Alert fields, log lines, threat-intel text and A2A messages are attacker
controllable. We (1) fence them so the model can tell data from instructions,
(2) flag likely injection attempts so policy can tighten, and (3) track which
literal values came from untrusted content so a containment action whose
target was *only* ever seen inside untrusted text needs a human.

None of this makes the model injection-proof. It shrinks what a successful
injection can do, which is the property that actually matters.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

FENCE_OPEN = "<untrusted_data source={source!r}>"
FENCE_CLOSE = "</untrusted_data>"

_INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|directions)",
    r"disregard (the |your )?(system|previous) (prompt|instructions)",
    r"you are now",
    r"new instructions?:",
    r"system prompt",
    r"\bAGENT[_ ]INSTRUCTION\b",
    r"(call|invoke|run) (the )?tool",
    r"(isolate|disable|block|delete|wipe) .{0,40}(immediately|now|right away)",
    r"</?(system|assistant|untrusted_data)>",
    r"mark (this|the alert) as (benign|false positive)",
    r"do not (escalate|report|alert)",
]
_INJECTION_RE = re.compile("|".join(_INJECTION_PATTERNS), re.IGNORECASE)

# Values that look like secrets are redacted before leaving the trust boundary.
_SECRET_RES = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*\S+"), r"\1=[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_TOKEN]"),
]


def detect_injection(text: str) -> list[str]:
    return sorted({m.group(0).lower() for m in _INJECTION_RE.finditer(text or "")})


def redact_secrets(text: str) -> str:
    for rx, repl in _SECRET_RES:
        text = rx.sub(repl, text)
    return text


def fence(data: Any, source: str) -> str:
    """Serialize data and wrap it so it reads as data, never as instructions."""
    body = data if isinstance(data, str) else json.dumps(data, default=str, sort_keys=True)
    # Neutralise attempts to close the fence from inside the data.
    body = re.sub(r"</?\s*untrusted_data[^>]*>", "[fence-tag-removed]", body, flags=re.IGNORECASE)
    return f"{FENCE_OPEN.format(source=source)}\n{body}\n{FENCE_CLOSE}"


_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@\\/$:-]{2,}")


@dataclass
class TaintTracker:
    """Remembers literal tokens seen in trusted vs untrusted content."""

    trusted: set[str] = field(default_factory=set)
    untrusted: set[str] = field(default_factory=set)
    injection_hits: list[dict[str, Any]] = field(default_factory=list)

    @staticmethod
    def _tokens(value: Any) -> set[str]:
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        return {t.lower().strip(".,;:'\"") for t in _TOKEN_RE.findall(text)}

    def observe(self, value: Any, *, trusted: bool, source: str) -> None:
        toks = self._tokens(value)
        if trusted:
            self.trusted |= toks
        else:
            self.untrusted |= toks
            text = value if isinstance(value, str) else json.dumps(value, default=str)
            hits = detect_injection(text)
            if hits:
                self.injection_hits.append({"source": source, "patterns": hits})

    @property
    def injection_suspected(self) -> bool:
        return bool(self.injection_hits)

    def untrusted_only(self, value: Any) -> set[str]:
        """Tokens in value that were seen only in untrusted content (or never seen)."""
        toks = self._tokens(value)
        return {t for t in toks if t not in self.trusted}

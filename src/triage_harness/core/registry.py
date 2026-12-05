"""Tool registry: the single source of truth for what can be executed.

Every tool has a typed argument model, a risk tier and a handler. The registry
also produces the JSON schema the model must emit (a discriminated union over
the tools a workflow is allowed to use) and a manifest whose description hashes
are pinned, so a changed tool description is detected rather than silently
trusted (defence against tool-description poisoning).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from .actions import RiskTier


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    args_model: type[BaseModel]
    handler: Callable[..., Any]
    risk: RiskTier
    scopes: frozenset[str] = field(default_factory=frozenset)
    idempotent: bool = True
    returns_untrusted: bool = False  # output contains attacker-controllable text
    version: str = "1"

    @property
    def description_hash(self) -> str:
        payload = json.dumps(
            {
                "name": self.name,
                "description": self.description,
                "schema": self.args_model.model_json_schema(),
                "risk": int(self.risk),
                "version": self.version,
            },
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode()).hexdigest()[:16]

    def catalog_entry(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "risk": self.risk.name,
            "args_schema": self.args_model.model_json_schema(),
        }


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> ToolSpec:
        if spec.name in self._tools:
            raise ValueError(f"tool already registered: {spec.name}")
        self._tools[spec.name] = spec
        return spec

    def tool(
        self,
        name: str,
        *,
        args: type[BaseModel],
        risk: RiskTier,
        description: str,
        scopes: Iterable[str] = (),
        idempotent: bool = True,
        returns_untrusted: bool = False,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.register(
                ToolSpec(
                    name=name,
                    description=description,
                    args_model=args,
                    handler=fn,
                    risk=risk,
                    scopes=frozenset(scopes),
                    idempotent=idempotent,
                    returns_untrusted=returns_untrusted,
                )
            )
            return fn

        return deco

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return sorted(self._tools)

    def specs(self, names: Iterable[str] | None = None) -> list[ToolSpec]:
        if names is None:
            return [self._tools[n] for n in self.names()]
        return [self._tools[n] for n in names if n in self._tools]

    # ----- manifest / pinning -------------------------------------------------
    def manifest(self) -> dict[str, str]:
        return {n: self._tools[n].description_hash for n in self.names()}

    def verify_manifest(self, pinned: dict[str, str]) -> list[str]:
        """Return a list of problems; empty means the registry matches the pin."""
        problems: list[str] = []
        current = self.manifest()
        for name, digest in pinned.items():
            if name not in current:
                problems.append(f"pinned tool missing: {name}")
            elif current[name] != digest:
                problems.append(f"tool definition changed: {name} ({digest} -> {current[name]})")
        for name in current:
            if name not in pinned:
                problems.append(f"unpinned tool present: {name}")
        return problems

    # ----- schema for structured output ----------------------------------------
    def plan_schema(self, allowed: Iterable[str], final_schema: dict[str, Any] | None = None) -> dict[str, Any]:
        """JSON schema for a Plan whose actions are a union of the allowed tools.

        Giving the model a closed union means structured-output decoding rejects
        unknown tools and malformed args before the executor ever sees them; the
        executor still re-validates, because not every provider enforces schemas.
        """
        variants = []
        for spec in self.specs(allowed):
            args_schema = _inline_refs(spec.args_model.model_json_schema())
            args_schema.pop("title", None)
            variants.append(
                {
                    "type": "object",
                    "properties": {
                        "tool": {"type": "string", "enum": [spec.name]},
                        "args": args_schema,
                        "rationale": {"type": "string"},
                    },
                    "required": ["tool", "args", "rationale"],
                    "additionalProperties": False,
                }
            )
        final = final_schema or {"type": "object"}
        return {
            "type": "object",
            "properties": {
                "reasoning_summary": {"type": "string"},
                "actions": {"type": "array", "items": {"anyOf": variants} if variants else {}},
                "done": {"type": "boolean"},
                "final": {"anyOf": [final, {"type": "null"}]},
            },
            "required": ["reasoning_summary", "actions", "done", "final"],
            "additionalProperties": False,
        }


def _inline_refs(schema: dict[str, Any]) -> dict[str, Any]:
    """Inline local $defs so each tool variant is self-contained."""
    defs = schema.pop("$defs", {})

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            if "$ref" in node and node["$ref"].startswith("#/$defs/"):
                return walk(dict(defs[node["$ref"].split("/")[-1]]))
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(schema)

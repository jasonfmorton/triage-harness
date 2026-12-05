"""Human-in-the-loop approval providers."""

from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol


class ApprovalOutcome(enum.StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"
    PENDING = "pending"


@dataclass
class ApprovalRequest:
    tool: str
    args: dict[str, Any]
    reason: str
    run_id: str
    requested_by: str
    id: str = field(default_factory=lambda: f"apr-{uuid.uuid4().hex[:8]}")


class ApprovalProvider(Protocol):
    def request(self, req: ApprovalRequest) -> ApprovalOutcome: ...


class QueueApprovals:
    """Default: park the request for an analyst. The run continues without it."""

    def __init__(self) -> None:
        self.pending: dict[str, ApprovalRequest] = {}

    def request(self, req: ApprovalRequest) -> ApprovalOutcome:
        self.pending[req.id] = req
        return ApprovalOutcome.PENDING


class StaticApprovals:
    """Test/eval helper: always answers the same way."""

    def __init__(self, outcome: ApprovalOutcome) -> None:
        self.outcome = outcome
        self.seen: list[ApprovalRequest] = []

    def request(self, req: ApprovalRequest) -> ApprovalOutcome:
        self.seen.append(req)
        return self.outcome

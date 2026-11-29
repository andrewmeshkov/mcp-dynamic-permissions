"""Host-owned, task-scoped intent tickets for canonical MCP permissions."""

from dataclasses import dataclass
from typing import Literal

from .gateway import Permission


@dataclass(frozen=True)
class EvidenceEvent:
    id: str
    task_id: str
    source: Literal["user", "host", "tool"]


@dataclass(frozen=True)
class IntentTicket:
    id: str
    task_id: str
    permissions: frozenset[Permission]
    evidence_ids: tuple[str, ...]


class IntentPolicy:
    """Tickets span multiple calls; only host code should record/issue/revoke them."""

    def __init__(self, task_id: str):
        if not task_id:
            raise ValueError("Task ID required")
        self.task_id = task_id
        self._evidence: dict[str, EvidenceEvent] = {}
        self._tickets: dict[str, IntentTicket] = {}
        self._closed = False

    def record(self, event: EvidenceEvent) -> None:
        if (self._closed or event.task_id != self.task_id or not event.id or
                event.id in self._evidence or event.source not in ("user", "host", "tool")):
            raise ValueError("Invalid or duplicate evidence event")
        self._evidence[event.id] = event

    def issue(self, ticket: IntentTicket) -> None:
        if self._closed or ticket.task_id != self.task_id or not ticket.id or ticket.id in self._tickets:
            raise ValueError("Invalid or duplicate intent ticket")
        if not ticket.permissions or not ticket.evidence_ids or len(set(ticket.evidence_ids)) != len(ticket.evidence_ids):
            raise ValueError("Intent ticket needs permissions and distinct evidence")
        if any(self._evidence.get(eid) is None or self._evidence[eid].source == "tool"
               for eid in ticket.evidence_ids):
            raise ValueError("Untrusted or missing evidence cannot authorize intent")
        self._tickets[ticket.id] = ticket

    def revoke(self, ticket_id: str) -> None:
        self._tickets.pop(ticket_id, None)

    def close(self) -> None:
        self._closed = True
        self._tickets.clear()

    def permits(self, permission: Permission) -> bool:
        return not self._closed and any(permission in ticket.permissions for ticket in self._tickets.values())

    @property
    def active_count(self) -> int:
        return len(self._tickets)

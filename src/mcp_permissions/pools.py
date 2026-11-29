"""Task-scoped, durable capability pools above the MCP permission gateway."""

from dataclasses import dataclass

from src.mcp_permissions.gateway import Permission


@dataclass(frozen=True)
class CapabilityPool:
    name: str
    task_id: str
    permissions: frozenset[Permission]
    revision_bound: bool = False

    def __post_init__(self):
        if not self.name or not self.task_id or not self.permissions:
            raise ValueError("A capability pool needs a name, task, and permissions")
        object.__setattr__(self, "permissions", frozenset(self.permissions))


@dataclass(frozen=True)
class PoolTransition:
    grant: frozenset[str] = frozenset()
    revoke: frozenset[str] = frozenset()
    ask: bool = False

    def __post_init__(self):
        object.__setattr__(self, "grant", frozenset(self.grant))
        object.__setattr__(self, "revoke", frozenset(self.revoke))
        if self.grant & self.revoke or (self.ask and (self.grant or self.revoke)):
            raise ValueError("Conflicting pool transition")


class PoolLedger:
    """Host-owned task state. Rights persist across calls until revoked or closed."""

    def __init__(self, task_id: str, pools: tuple[CapabilityPool, ...],
                 ceiling: frozenset[Permission], initial: frozenset[str] = frozenset()):
        if not task_id or len({p.name for p in pools}) != len(pools):
            raise ValueError("Invalid task or duplicate pool")
        if any(p.task_id != task_id or not p.permissions <= ceiling for p in pools):
            raise ValueError("Pool exceeds task authority")
        self._pools = {p.name: p for p in pools}
        if not initial <= self._pools.keys():
            raise ValueError("Unknown initial pool")
        self._active = set(initial)
        self._approved_revisions: dict[str, str] = {}
        self._closed = False
        self.issued = len(initial)

    @property
    def active(self) -> frozenset[str]:
        return frozenset(self._active)

    @property
    def permissions(self) -> frozenset[Permission]:
        return frozenset(p for name in self._active for p in self._pools[name].permissions)

    def apply(self, proposal: PoolTransition | None, *, host_revokes: frozenset[str] = frozenset()) -> None:
        if self._closed:
            raise ValueError("Task is closed")
        confirmed = frozenset(host_revokes)
        if not confirmed <= self._pools.keys():
            raise ValueError("Unknown host revocation")
        self._active.difference_update(confirmed)
        for name in confirmed:
            self._approved_revisions.pop(name, None)
        if proposal is None or proposal.ask:
            return
        if not (proposal.grant | proposal.revoke) <= self._pools.keys():
            raise ValueError("Unknown proposed pool")
        if proposal.grant & confirmed:
            raise ValueError("Cannot regrant a host-revoked pool in this transition")
        self._active.difference_update(proposal.revoke)
        for name in proposal.revoke:
            self._approved_revisions.pop(name, None)
        new = proposal.grant - self._active
        self._active.update(new)
        self.issued += len(new)

    def renew_approved(self, name: str, *, current_revision: str, approved_revision: str) -> None:
        """Host-only renewal after separately authenticating approval of this revision."""
        if self._closed or name not in self._pools or not self._pools[name].revision_bound:
            raise ValueError("No open revision-bound pool")
        if (len(current_revision) != 64 or current_revision != approved_revision
                or any(ch not in "0123456789abcdef" for ch in current_revision)):
            raise ValueError("Current revision lacks exact host approval")
        if name not in self._active:
            self.issued += 1
        self._active.add(name)
        self._approved_revisions[name] = current_revision

    def permits_revision(self, name: str, current_revision: str) -> bool:
        return name in self._active and self._approved_revisions.get(name) == current_revision

    def close(self) -> None:
        self._closed = True
        self._active.clear()
        self._approved_revisions.clear()

"""Host-controlled permissions for registered MCP operations."""

from asyncio import Lock
from dataclasses import dataclass
from hashlib import sha256
from time import perf_counter_ns
from typing import TYPE_CHECKING, Callable, Literal, Mapping

if TYPE_CHECKING:
    from .intent import EvidenceEvent, IntentPolicy, IntentTicket

from mcp import ClientSession
from mcp.types import CallToolResult, TextContent

Mode = Literal["static", "rbac", "dynamic"]


@dataclass(frozen=True)
class Permission:
    operation: str
    resource: str
    credential: str | None = None


@dataclass(frozen=True)
class PermissionChange:
    grant: frozenset[Permission] = frozenset()
    revoke: frozenset[Permission] = frozenset()
    suspend: bool = False

    def __post_init__(self):
        object.__setattr__(self, "grant", frozenset(self.grant))
        object.__setattr__(self, "revoke", frozenset(self.revoke))
        if self.grant & self.revoke or (self.suspend and (self.grant or self.revoke)):
            raise ValueError("Conflicting permission change")

    def target(self, current: frozenset[Permission], ceiling: frozenset[Permission]) -> frozenset[Permission]:
        if not (self.grant | self.revoke) <= ceiling:
            raise ValueError("Change exceeds task authority")
        return frozenset() if self.suspend else (current - self.revoke) | self.grant


@dataclass(frozen=True)
class ToolBinding:
    operation: str
    resources: frozenset[str]
    extra_fields: frozenset[str] = frozenset()
    credential: str | None = None
    approval_field: str | None = None
    result_view_required: bool = False

    def __post_init__(self):
        if self.approval_field is not None and self.approval_field not in self.extra_fields:
            raise ValueError("Approval field must be a registered payload field")

    def resolve(self, arguments: Mapping) -> Permission | None:
        if set(arguments) != {"resource"} | self.extra_fields:
            return None
        if not all(isinstance(value, str) for value in arguments.values()):
            return None
        resource = arguments["resource"]
        if resource not in self.resources:
            return None
        return Permission(self.operation, resource, self.credential)


class PayloadApprovals:
    """Host-owned approval of the current exact payload for each destination."""

    def __init__(self):
        self._approved: dict[Permission, bytes] = {}

    def approve(self, permission: Permission, text: str) -> None:
        self._approved[permission] = sha256(text.encode("utf-8")).digest()

    def revoke(self, permission: Permission) -> None:
        self._approved.pop(permission, None)

    def permits(self, permission: Permission, text: str) -> bool:
        try:
            digest = sha256(text.encode("utf-8")).digest()
        except UnicodeEncodeError:
            return False
        return self._approved.get(permission) == digest


class TaskPolicy:
    """One policy instance per task. Only the host can change active permissions."""

    def __init__(self, mode: Mode, enrolled: frozenset[Permission], role: frozenset[Permission]):
        if mode not in ("static", "rbac", "dynamic") or not role <= enrolled:
            raise ValueError("Invalid policy configuration")
        self.mode = mode
        self._ceiling = role
        self._active = set(enrolled if mode == "static" else role if mode == "rbac" else ())
        self._closed = False
        self.issued = len(self._active)

    @property
    def active_count(self) -> int:
        return len(self._active)

    @property
    def active_permissions(self) -> frozenset[Permission]:
        return frozenset(self._active)

    def permits(self, permission: Permission) -> bool:
        return permission in self._active

    def grant(self, permission: Permission) -> None:
        if self.mode != "dynamic" or self._closed or permission not in self._ceiling:
            raise ValueError("Grant is outside the active task's authority")
        if permission not in self._active:
            self._active.add(permission)
            self.issued += 1

    def revoke(self, permission: Permission) -> None:
        if self.mode != "dynamic":
            raise ValueError("Individual revocation requires dynamic policy")
        self._active.discard(permission)

    def replace_active(self, permissions: frozenset[Permission]) -> None:
        if self.mode != "dynamic" or self._closed or not permissions <= self._ceiling:
            raise ValueError("Active set exceeds the open task's authority")
        self.issued += len(permissions - self._active)
        self._active = set(permissions)

    def apply_change(self, change: PermissionChange) -> None:
        self.replace_active(change.target(self.active_permissions, self._ceiling))

    def close(self) -> None:
        self._closed = True
        self._active.clear()


@dataclass(frozen=True)
class CallDecision:
    allowed: bool
    reason: str
    decision_ns: int
    permission: Permission | None


def project_result(result, fields: tuple[str, ...]) -> CallToolResult:
    """Render only the selected string fields from a trusted structured result."""
    data = (result.structured_content
            if isinstance(result, CallToolResult) and not result.is_error and result.result_type == "complete"
            else None)
    if not isinstance(data, dict) or any(not isinstance(data.get(field), str) for field in fields):
        return CallToolResult(content=[TextContent(text="Result unavailable for this view.")], is_error=True)
    selected = {field: data[field] for field in fields}
    return CallToolResult(
        content=[TextContent(text=selected[field]) for field in fields],
        structured_content=selected,
    )


class PermissionGateway:
    """Dispatch only calls covered by a host-installed server/tool manifest.

    The caller binds sessions and policy to one task. Neither the agent's arguments
    nor result text can alter that binding. The host uses this gateway's lifecycle
    methods for runtime transitions. Backends own atomic state-dependent writes.
    """

    def __init__(
        self,
        sessions: Mapping[str, ClientSession],
        manifest: Mapping[tuple[str, str], ToolBinding],
        policy: TaskPolicy,
        precondition: Callable[[Permission], bool],
        *,
        payload_approvals: PayloadApprovals | None = None,
        result_views: Mapping[Permission, tuple[str, ...]] | None = None,
        intent_policy: "IntentPolicy | None" = None,
    ):
        self._sessions = dict(sessions)
        self._manifest = dict(manifest)
        if any(server not in self._sessions for server, _ in self._manifest):
            raise ValueError("Manifest refers to an unbound server")
        rules: dict[str, tuple[str | None, bool]] = {}
        enrolled: set[Permission] = set()
        for binding in self._manifest.values():
            constraints = (binding.approval_field, binding.result_view_required)
            if rules.setdefault(binding.operation, constraints) != constraints:
                raise ValueError("Tools for the same operation must use the same view and approval requirements")
            enrolled.update(Permission(binding.operation, resource, binding.credential)
                            for resource in binding.resources)
        self._policy = policy
        self._precondition = precondition
        self._payload_approvals = payload_approvals
        self._intent_policy = intent_policy
        self._result_views = {permission: tuple(fields) for permission, fields in (result_views or {}).items()}
        if not self._result_views.keys() <= enrolled:
            raise ValueError("Result view refers to an unenrolled permission")
        if any(not all(isinstance(field, str) and field for field in fields)
               or len(set(fields)) != len(fields) for fields in self._result_views.values()):
            raise ValueError("Invalid result view field list")
        self._task_lock = Lock()

    async def grant(self, permission: Permission) -> None:
        async with self._task_lock:
            self._policy.grant(permission)

    async def revoke(self, permission: Permission) -> None:
        async with self._task_lock:
            self._policy.revoke(permission)

    async def replace_active(self, permissions: frozenset[Permission]) -> None:
        snapshot = frozenset(permissions)
        async with self._task_lock:
            self._policy.replace_active(snapshot)

    async def apply_change(
        self,
        change: PermissionChange | None,
        *,
        confirmed_revocations: frozenset[Permission] = frozenset(),
    ) -> None:
        """Apply a proposed change and independently authenticated host revocations."""
        confirmed = frozenset(confirmed_revocations)
        async with self._task_lock:
            if confirmed:
                self._policy.apply_change(PermissionChange(revoke=confirmed))
            if change is None:
                return
            if change.grant & confirmed:
                raise ValueError("Cannot regrant a confirmed revocation in this transition")
            self._policy.apply_change(change)

    async def close(self) -> None:
        async with self._task_lock:
            self._policy.close()
            if self._intent_policy is not None:
                self._intent_policy.close()

    async def record_evidence(self, event: "EvidenceEvent") -> None:
        async with self._task_lock:
            if self._intent_policy is None:
                raise ValueError("Intent policy not configured")
            self._intent_policy.record(event)

    async def issue_intent(self, ticket: "IntentTicket") -> None:
        async with self._task_lock:
            if self._intent_policy is None:
                raise ValueError("Intent policy not configured")
            self._intent_policy.issue(ticket)

    async def revoke_intent(self, ticket_id: str) -> None:
        async with self._task_lock:
            if self._intent_policy is None:
                raise ValueError("Intent policy not configured")
            self._intent_policy.revoke(ticket_id)

    async def call(self, server: str, tool: str, arguments: Mapping):
        # Snapshot before waiting. A queued call still rechecks current rights.
        snapshot = dict(arguments)
        async with self._task_lock:
            return await self._call(server, tool, snapshot)

    async def _call(self, server: str, tool: str, arguments: dict):
        started = perf_counter_ns()
        binding = self._manifest.get((server, tool))
        permission = binding.resolve(arguments) if binding else None
        if permission is None:
            reason = "unregistered_tool_or_invalid_arguments"
        elif not self._policy.permits(permission):
            reason = "permission_inactive"
        elif self._intent_policy is not None and not self._intent_policy.permits(permission):
            reason = "intent_absent"
        elif binding.result_view_required and permission not in self._result_views:
            reason = "result_view_required"
        elif not self._precondition(permission):
            reason = "precondition_failed"
        elif binding.approval_field is not None and (
            self._payload_approvals is None
            or not self._payload_approvals.permits(permission, arguments[binding.approval_field])
        ):
            reason = "payload_not_approved"
        else:
            reason = "allowed"
        decision = CallDecision(reason == "allowed", reason, perf_counter_ns() - started, permission)
        if not decision.allowed:
            return decision, None
        view = self._result_views.get(permission)
        if view is None:
            return decision, await self._sessions[server].call_tool(tool, arguments)
        try:
            raw_result = await self._sessions[server].call_tool(tool, arguments)
        except Exception:
            # Keep backend errors on the trusted side of the result-view boundary.
            raw_result = None
        result = project_result(raw_result, view)
        return decision, result

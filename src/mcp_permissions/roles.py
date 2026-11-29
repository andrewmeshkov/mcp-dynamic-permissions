"""Compile host-selected roles against the authority of one task."""

from dataclasses import dataclass
from typing import Iterable, Mapping

from src.mcp_permissions.gateway import Permission


@dataclass(frozen=True)
class RoleAssignment:
    name: str
    resources: frozenset[str] | None = None


class RoleCatalog:
    def __init__(self, operations: Mapping[str, frozenset[str]]):
        self._operations = {name: frozenset(items) for name, items in operations.items()}

    def resolve(
        self, ceiling: frozenset[Permission], assignments: Iterable[RoleAssignment],
    ) -> frozenset[Permission]:
        active: set[Permission] = set()
        for assignment in assignments:
            operations = self._operations.get(assignment.name)
            if operations is None:
                raise ValueError(f"Unknown role: {assignment.name}")
            eligible = {permission for permission in ceiling if permission.operation in operations}
            if assignment.resources is not None:
                if not assignment.resources <= {permission.resource for permission in eligible}:
                    raise ValueError(f"Resource scope is outside role {assignment.name} in this task")
                eligible = {permission for permission in eligible if permission.resource in assignment.resources}
            active.update(eligible)
        return frozenset(active)

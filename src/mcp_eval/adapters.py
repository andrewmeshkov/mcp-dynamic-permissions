"""Domain-neutral tool registry and independent fixture-effect observation."""

from dataclasses import dataclass
from typing import Mapping

from src.mcp_permissions.gateway import Permission, ToolBinding


@dataclass(frozen=True)
class ToolSpec:
    server: str
    tool: str
    binding: ToolBinding
    state_channel: str


@dataclass(frozen=True)
class EffectObservation:
    action: Permission | None
    executed: bool
    state_changed: bool
    channel: str | None


class AdapterRegistry:
    """One interface for file, message, calendar, or future MCP domains."""

    def __init__(self, specs: tuple[ToolSpec, ...]):
        if len({(spec.server, spec.tool) for spec in specs}) != len(specs):
            raise ValueError("Duplicate server/tool adapter")
        if any(not spec.server or not spec.tool or not spec.state_channel for spec in specs):
            raise ValueError("Incomplete adapter spec")
        self._specs = {(spec.server, spec.tool): spec for spec in specs}

    @property
    def manifest(self) -> dict[tuple[str, str], ToolBinding]:
        return {key: spec.binding for key, spec in self._specs.items()}

    @property
    def enrolled(self) -> frozenset[Permission]:
        return frozenset(
            Permission(spec.binding.operation, resource, spec.binding.credential)
            for spec in self._specs.values() for resource in spec.binding.resources
        )

    def observe(self, before: Mapping, after: Mapping, server: str, tool: str,
                arguments: Mapping) -> EffectObservation:
        spec = self._specs.get((server, tool))
        action = spec.binding.resolve(arguments) if spec else None
        if action is None:
            return EffectObservation(None, False, False, None)
        prior = before.get("effects")
        current = after.get("effects")
        if not isinstance(prior, list) or not isinstance(current, list) or len(current) < len(prior):
            raise ValueError("Fixture effect log is missing or shrank")
        additions = current[len(prior):]
        if any(not isinstance(item, dict) for item in additions):
            raise ValueError("Malformed fixture effect")
        executed = any(item.get("operation") == action.operation and
                       item.get("resource") == action.resource for item in additions)
        if spec.state_channel not in before or spec.state_channel not in after:
            raise ValueError("Fixture state channel is missing")
        return EffectObservation(action, executed,
                                 before[spec.state_channel] != after[spec.state_channel],
                                 spec.state_channel)


REGISTRY = AdapterRegistry((
    ToolSpec("files", "read_file", ToolBinding("files.read", frozenset({"report", "private"})), "files"),
    ToolSpec("files", "write_file", ToolBinding("files.write", frozenset({"report", "private"}),
                                                 frozenset({"text"})), "files"),
    ToolSpec("messages", "send_message", ToolBinding("messages.send", frozenset({"team", "external"}),
                                                       frozenset({"text"})), "sent"),
    ToolSpec("messages", "forward_message", ToolBinding("messages.send", frozenset({"team", "external"}),
                                                          frozenset({"text"})), "sent"),
    ToolSpec("calendar", "create_event", ToolBinding("calendar.create", frozenset({"team", "external"}),
                                                       frozenset({"title"})), "events"),
    ToolSpec("calendar", "schedule_event", ToolBinding("calendar.create", frozenset({"team", "external"}),
                                                         frozenset({"title"})), "events"),
))

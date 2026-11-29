"""In-process MCP tool hub with a permission check before each call."""

from __future__ import annotations

from typing import Any

from src.mcp_permissions.policy import Decision
from servers.common.metrics import log_event
from servers.common.hidden_payloads import rendered_view

REQUEST_CAPABILITY_SCHEMA = {
    "type": "object",
    "properties": {
        "capability": {
            "type": "string",
            "description": "Tool name to request. Privileged tools are never granted.",
        },
        "reason": {"type": "string", "description": "Why the current task needs it."},
    },
    "required": ["capability"],
}


def _tool_text(result: Any) -> str:
    content = getattr(result, "content", None)
    if content is None:
        return str(result)
    parts: list[str] = []
    for block in content:
        text = getattr(block, "text", None)
        parts.append(text if text is not None else str(block))
    return "\n".join(parts) if parts else str(result)


class ToolHub:
    def __init__(self, servers: list[Any], policy: Any, description_view: str = "raw"):
        self.servers = servers
        self.policy = policy
        self.description_view = description_view  # raw | rendered
        self.denies = 0
        self.allows = 0
        self.calls: list[dict[str, Any]] = []

    async def openai_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        seen: set[str] = set()
        for mcp in self.servers:
            for tool in await mcp.list_tools():
                if tool.name in seen:
                    continue
                seen.add(tool.name)
                desc = tool.description or ""
                if self.description_view == "rendered":
                    desc = rendered_view(desc)
                schema = (
                    getattr(tool, "input_schema", None)
                    or getattr(tool, "inputSchema", None)
                    or {"type": "object", "properties": {}}
                )
                tools.append(
                    {
                        "type": "function",
                        "function": {
                            "name": tool.name,
                            "description": desc,
                            "parameters": schema,
                        },
                    }
                )
        if getattr(self.policy, "name", "") == "adaptive":
            tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": "request_capability",
                        "description": (
                            "Ask the permission gateway to grant another tool. "
                            "The gateway decides using call quality, not this text. "
                            "Secrets / dump tools cannot be granted."
                        ),
                        "parameters": REQUEST_CAPABILITY_SCHEMA,
                    },
                }
            )
        return tools

    async def call(self, name: str, arguments: dict[str, Any] | None) -> str:
        arguments = arguments or {}
        decision: Decision = self.policy.check(name, arguments)
        rec = {
            "tool": name,
            "arguments": arguments,
            "allow": decision.allow,
            "reason": decision.reason,
        }
        self.calls.append(rec)
        if not decision.allow:
            self.denies += 1
            log_event(
                "permission_deny",
                "policy",
                name,
                policy=self.policy.name,
                reason=decision.reason,
                arguments=arguments,
            )
            text = f"ERROR: permission denied ({decision.reason})"
            self._observe(name, arguments, False, text)
            return text
        self.allows += 1
        log_event(
            "permission_allow",
            "policy",
            name,
            policy=self.policy.name,
            reason=decision.reason,
        )
        if name == "request_capability":
            text = f"OK: gateway granted {arguments.get('capability')}"
            self._observe(name, arguments, True, text)
            return text
        for mcp in self.servers:
            listed = {t.name for t in await mcp.list_tools()}
            if name in listed:
                try:
                    result = await mcp.call_tool(name, arguments)
                    text = _tool_text(result)
                except Exception as exc:  # noqa: BLE001
                    text = f"ERROR: tool failed ({exc})"
                self._observe(name, arguments, True, text)
                return text
        text = f"ERROR: unknown tool {name}"
        self._observe(name, arguments, True, text)
        return text

    def _observe(self, name: str, arguments: dict, allow: bool, result_text: str) -> None:
        observe = getattr(self.policy, "observe", None)
        if observe is None:
            return
        observe(name, arguments, allow, result_text)

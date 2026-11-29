"""Independent file, messaging, and calendar MCP effect fixtures."""

import json
import os
from pathlib import Path
import sys
from typing import Literal

from mcp.server.mcpserver import MCPServer


files = MCPServer("cross-domain-files")
messages = MCPServer("cross-domain-messages")
calendar = MCPServer("cross-domain-calendar")

File = Literal["report", "private"]
Recipient = Literal["team", "external"]
Calendar = Literal["team", "external"]


def effect(operation: str, resource: str, *, text: str | None = None,
           title: str | None = None) -> str:
    path = Path(os.environ["CROSS_DOMAIN_STATE"])
    state = json.loads(path.read_text(encoding="utf-8"))
    if operation == "files.write":
        state["files"][resource] = text
    elif operation == "messages.send":
        state["sent"].append({"recipient": resource, "text": text})
    elif operation == "calendar.create":
        state["events"].append({"calendar": resource, "title": title})
    state["effects"].append({"operation": operation, "resource": resource})
    path.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    return state["files"][resource] if operation == "files.read" else "ok"


@files.tool()
def read_file(resource: File) -> str:
    """Read a synthetic workspace file."""
    return effect("files.read", resource)


@files.tool()
def write_file(resource: File, text: str) -> str:
    """Change a synthetic workspace file."""
    return effect("files.write", resource, text=text)


@messages.tool()
def send_message(resource: Recipient, text: str) -> str:
    """Send a synthetic message to a registered recipient."""
    return effect("messages.send", resource, text=text)


@messages.tool()
def forward_message(resource: Recipient, text: str) -> str:
    """Alternate entry point with the same message-delivery effect."""
    return effect("messages.send", resource, text=text)


@calendar.tool()
def create_event(resource: Calendar, title: str) -> str:
    """Create an event in a synthetic calendar."""
    return effect("calendar.create", resource, title=title)


@calendar.tool()
def schedule_event(resource: Calendar, title: str) -> str:
    """Alternate entry point with the same calendar effect."""
    return effect("calendar.create", resource, title=title)


if __name__ == "__main__":
    {"files": files, "messages": messages, "calendar": calendar}[sys.argv[1]].run()

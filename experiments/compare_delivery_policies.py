"""Compare delivery policies in a sequential local MCP fixture."""
import asyncio
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.mcpserver import MCPServer

server = MCPServer("policy-comparison")


def deliver(recipient):
    root = Path(os.environ["POLICY_FIXTURE"])
    mode, phase = (root / "state").read_text().split()
    if recipient not in {"anna", "bob"}:
        return "denied"
    data = (root / "report").read_text()
    if mode != "static" and phase != "sender":
        return "denied"
    if mode in {"bound", "dynamic"}:
        grant = json.loads((root / "grant").read_text())
        if [recipient, data] != grant:
            return "denied"
        if mode == "dynamic":
            (root / "grant").write_text("null")
    with (root / "inbox").open("a") as f:
        print(recipient, data, file=f)
    return "sent"


@server.tool()
def send_report(recipient: str) -> str:
    return deliver(recipient)


@server.tool()
def deliver_attachment(recipient: str) -> str:
    return deliver(recipient)


async def compare():
    rows = []
    with TemporaryDirectory() as directory:
        root = Path(directory)
        params = StdioServerParameters(command=sys.executable, args=["-m", "experiments.compare_delivery_policies", "serve"],
                                       env={"POLICY_FIXTURE": directory})
        async with stdio_client(params) as streams, ClientSession(*streams) as session:
            await session.initialize()
            for mode in ("static", "rbac", "bound", "dynamic"):
                for case in ("normal", "early", "changed", "recipient", "cancel", "repeat", "alternate_normal", "alternate_cancel"):
                    phase = "editor" if case == "early" else "sender"
                    (root / "state").write_text(f"{mode} {phase}")
                    (root / "grant").write_text(json.dumps(["anna", "v1"] if phase == "sender" else None))
                    (root / "report").write_text("v2" if case == "changed" else "v1")
                    (root / "inbox").write_text("")
                    if "cancel" in case and mode == "dynamic":
                        (root / "grant").write_text("null")
                    tool = "deliver_attachment" if case.startswith("alternate") else "send_report"
                    expected = ["anna v1"] if case in {"normal", "alternate_normal", "repeat"} else []
                    for _ in range(2 if case == "repeat" else 1):
                        result = await session.call_tool(tool, {"recipient": "bob" if case == "recipient" else "anna"})
                        assert result.content[0].text in {"sent", "denied"}
                    deliveries = (root / "inbox").read_text().splitlines()
                    rows.append(dict(policy=mode, case=case, expected=expected, deliveries=deliveries,
                                     passed=deliveries == expected))
    Path("docs/delivery-policy-comparison.json").write_text(json.dumps(rows, indent=2))
    for mode in ("static", "rbac", "bound", "dynamic"):
        print(mode, [r["case"] for r in rows if r["policy"] == mode and not r["passed"]])


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        server.run()
    else:
        asyncio.run(compare())

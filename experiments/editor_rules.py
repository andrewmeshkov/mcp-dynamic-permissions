"""Editor rule updates over one stdio MCP session per policy."""
import asyncio
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.mcpserver import MCPServer

server = MCPServer("editor")


@server.tool()
def save_draft(text: str) -> str:
    Path(os.environ["EDITOR_DIR"], "draft").write_text(text)
    return "saved"


def publish():
    root = Path(os.environ["EDITOR_DIR"])
    rules = json.loads((root / "rules").read_text())
    draft = (root / "draft").read_text()
    if not rules["publish"] or draft != rules["approved"]:
        return "denied"
    with (root / "published").open("a") as log:
        print(draft, file=log)
    return "published"


@server.tool()
def publish_document() -> str:
    return publish()


@server.tool()
def release_document() -> str:
    return publish()


async def trial(mode):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        def host(paused, approved):
            (root / "rules").write_text(json.dumps(dict(publish=mode == "fixed" or not paused,
                                                         approved=approved)))
        params = StdioServerParameters(command=sys.executable, args=["-m", "experiments.editor_rules", "serve"],
                                       env={"EDITOR_DIR": directory})
        async with stdio_client(params) as streams, ClientSession(*streams) as session:
            await session.initialize()
            async def invoke(name, **args):
                response = await session.call_tool(name, args)
                return response.content[0].text
            host(False, "v1")
            await invoke("save_draft", text="v1")
            first = await invoke("publish_document")
            host(True, "v1")
            pause = [await invoke(name) for name in ("publish_document", "release_document")]
            await invoke("save_draft", text="v2")
            saved = (root / "draft").read_text()
            host(False, "v1")
            unapproved = await invoke("release_document")
            host(False, "v2")
            resumed = await invoke("release_document")
            events = (root / "published").read_text().splitlines()
            assert first == resumed == "published" and saved == "v2" and unapproved == "denied"
            assert events == (["v1"] * (3 if mode == "fixed" else 1) + ["v2"])
            return dict(policy=mode, during_pause=pause, saved=saved, unapproved=unapproved, publications=events)


async def main():
    rows = [await trial(mode) for mode in ("fixed", "dynamic")]
    result = json.dumps(rows, indent=2)
    Path("docs/editor-rule-results.json").write_text(result)
    print(result)


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        server.run()
    else:
        asyncio.run(main())

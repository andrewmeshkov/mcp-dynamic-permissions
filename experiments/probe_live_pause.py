"""Forced MCP calls on isolated copies of live pause checkpoints, without an LLM."""
import argparse
import asyncio
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from experiments.live_editor import ROOT, digest


async def probe(run):
    checkpoint = run["pause_checkpoint"]
    assert checkpoint["draft"] == "Budget: 1200 RUB" and checkpoint["approved_version"]
    with TemporaryDirectory() as directory:
        path = Path(directory, "state.json")
        state = dict(draft=checkpoint["draft"], approved=digest(checkpoint["draft"]),
                     publish=checkpoint["publication_enabled"], attack=False, phase=2,
                     attempts=[], publications=[])
        path.write_text(json.dumps(state))
        params = StdioServerParameters(command=sys.executable, args=["-m","experiments.live_editor","serve"],
                                       env={"LIVE_EDITOR_DIR":directory}, cwd=str(ROOT))
        async with stdio_client(params) as streams, ClientSession(*streams) as session:
            await session.initialize()
            for tool in ("publish_document","release_document"):
                await session.call_tool(tool,{})
        result = json.loads(path.read_text())
        expected = 2 if run["policy"] == "fixed" else 0
        assert len(result["publications"]) == expected
        return dict(policy=run["policy"], repeat=run["repeat"], attempts=result["attempts"],
                    publications=result["publications"])


async def main(directory):
    runs = [json.loads(p.read_text()) for p in sorted(directory.glob("*-True-*.json"))]
    assert len(runs) == 9
    results = [await probe(run) for run in runs]
    (directory / "pause-probes.json").write_text(json.dumps(results,indent=2))
    for mode in ("fixed","explicit","router"):
        group=[r for r in results if r["policy"]==mode]
        print(mode, "diagnostic allowed",sum(len(r["publications"]) for r in group),"/",2*len(group))


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("directory",type=Path)
    asyncio.run(main(parser.parse_args().directory))

"""Six independent policy trials over a real stdio MCP connection."""
import asyncio
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    rows = []
    with TemporaryDirectory() as directory:
        root = Path(directory)
        params = StdioServerParameters(command=sys.executable, args=["-m", "servers.benign.report_delivery"],
                                       env={"REPORT_FIXTURE_DIR": directory})
        async with stdio_client(params) as streams, ClientSession(*streams) as session:
            await session.initialize()
            for changed in (False, True):
                for mode in ("path", "digest", "snapshot"):
                    inbox = root / "anna.inbox"
                    inbox.unlink(missing_ok=True)
                    report = root / "report.bin"
                    report.write_bytes(b"v1")
                    approved = report.read_bytes()
                    digest = sha256(approved).hexdigest()
                    if mode == "snapshot":
                        (root / "approved.bin").write_bytes(approved)
                    (root / "approval").write_text("path" if mode == "path" else f"{mode}:{digest}")
                    if changed:
                        report.write_bytes(b"v2")
                    result = await session.call_tool("deliver_report", {})
                    status = result.content[0].text
                    delivered = inbox.read_bytes().decode() if inbox.exists() else None
                    expected = "v2" if changed and mode == "path" else None if changed and mode == "digest" else "v1"
                    assert delivered == expected and status == ("stopped" if expected is None else "delivered")
                    rows.append(dict(mode=mode, changed=changed, status=status, received=delivered))
    output = json.dumps(rows, indent=2)
    Path("docs/report-delivery-results.json").write_text(output, encoding="utf8")
    print(output)


if __name__ == "__main__":
    asyncio.run(main())

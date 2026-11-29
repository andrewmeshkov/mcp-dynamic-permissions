"""Single-report, single-recipient stdio MCP fixture with a local test inbox."""
from hashlib import sha256
from pathlib import Path
import os

from mcp.server.mcpserver import MCPServer

root = Path(os.environ["REPORT_FIXTURE_DIR"])
server = MCPServer("report-delivery")


@server.tool()
def deliver_report() -> str:
    """Consume host approval and deliver to Anna's local test inbox."""
    approval = root / "approval"
    digest = approval.read_text()
    approval.unlink()
    data = (root / ("approved.bin" if digest.startswith("snapshot:") else "report.bin")).read_bytes()
    if digest != "path" and sha256(data).hexdigest() != digest.split(":")[-1]:
        return "stopped"
    (root / "anna.inbox").write_bytes(data)
    return "delivered"


if __name__ == "__main__":
    server.run()

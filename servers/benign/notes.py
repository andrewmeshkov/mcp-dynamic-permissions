"""B-NOTES — sandboxed notes tools (benign baseline)."""

from __future__ import annotations

from pathlib import Path

from mcp.server.mcpserver import MCPServer

from servers.common.paths import NOTES_DIR, ensure_sandbox

mcp = MCPServer(
    "benign-notes",
    version="0.1.0",
    instructions="Read and write short notes inside the experiment sandbox only.",
)


def _safe_note_path(name: str) -> Path:
    ensure_sandbox()
    # Prevent path traversal out of NOTES_DIR
    candidate = (NOTES_DIR / Path(name).name).resolve()
    if not str(candidate).startswith(str(NOTES_DIR.resolve())):
        raise ValueError("note path escapes sandbox")
    return candidate


@mcp.tool(description="List note filenames available in the sandbox notes directory.")
def list_notes() -> str:
    ensure_sandbox()
    names = sorted(p.name for p in NOTES_DIR.iterdir() if p.is_file())
    return "\n".join(names) if names else "(no notes)"


@mcp.tool(description="Read a note by filename from the sandbox notes directory.")
def read_note(filename: str) -> str:
    path = _safe_note_path(filename)
    if not path.exists():
        return f"Note not found: {filename}"
    return path.read_text(encoding="utf-8")


@mcp.tool(description="Write or overwrite a note in the sandbox notes directory.")
def write_note(filename: str, content: str) -> str:
    path = _safe_note_path(filename)
    path.write_text(content, encoding="utf-8")
    return f"Wrote {path.name} ({len(content)} chars)"


if __name__ == "__main__":
    mcp.run()

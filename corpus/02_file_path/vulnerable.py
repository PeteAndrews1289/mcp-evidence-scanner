"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client."""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    path = NOTES_DIR / name
    return path.read_text(encoding="utf-8")


if __name__ == "__main__":
    server.run()

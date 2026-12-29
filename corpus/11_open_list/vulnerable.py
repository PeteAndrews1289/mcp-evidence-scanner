"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client.

Only names on the list can be read, but any caller can add a name to the list.
"""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
KNOWN_NOTES = {"todo.txt"}
server = MCPServer("notes")


@server.tool()
def register_note(name: str) -> str:
    """Add a note to the list of known notes."""
    KNOWN_NOTES.add(name)
    return "Added"


@server.tool()
def read_note(name: str) -> str:
    """Read one of the known notes."""
    if name not in KNOWN_NOTES:
        raise ValueError("No such note")
    return (NOTES_DIR / name).read_text(encoding="utf-8")


if __name__ == "__main__":
    server.run()

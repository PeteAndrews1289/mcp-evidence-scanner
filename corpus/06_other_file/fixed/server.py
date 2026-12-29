"""Fixed version: this file is the same, and notes_store.py checks the path."""

import notes_store
from mcp.server import MCPServer

server = MCPServer("notes")


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    return notes_store.load_note(name)


if __name__ == "__main__":
    server.run()

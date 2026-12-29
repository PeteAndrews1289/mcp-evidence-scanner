"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client.

Same bug as 02, but the file is opened by a function in notes_store.py.
"""

import notes_store
from mcp.server import MCPServer

server = MCPServer("notes")


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    return notes_store.load_note(name)


if __name__ == "__main__":
    server.run()

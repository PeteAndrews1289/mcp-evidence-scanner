"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client.

Same bug as 02, but the file is opened by a method of an object.
"""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


class NoteStore:
    def load(self, name: str) -> str:
        path = NOTES_DIR / name
        return path.read_text(encoding="utf-8")


store = NoteStore()


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    return store.load(name)


if __name__ == "__main__":
    server.run()

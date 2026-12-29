"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client.

The service is handed the function it uses to find a note, and it is handed one that checks nothing.
"""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


def any_path(name: str) -> Path:
    return NOTES_DIR / name


def checked_path(name: str) -> Path:
    path = (NOTES_DIR / name).resolve()
    if not path.is_relative_to(NOTES_DIR):
        raise ValueError("That note is outside the notes folder")
    return path


class NoteService:
    def __init__(self, find_path):
        self.find_path = find_path

    def read(self, name: str) -> str:
        return self.find_path(name).read_text(encoding="utf-8")


service = NoteService(find_path=any_path)


@server.tool()
def read_note(name: str) -> str:
    """Read a note."""
    return service.read(name)


if __name__ == "__main__":
    server.run()

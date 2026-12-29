"""Fixed version: being on the list is not enough. The path is checked too."""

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
    path = (NOTES_DIR / name).resolve()
    if not path.is_relative_to(NOTES_DIR):
        raise ValueError("That note is outside the notes folder")
    return path.read_text(encoding="utf-8")


if __name__ == "__main__":
    server.run()

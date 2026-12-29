"""Fixed version: every path the helper returns has been checked."""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


def checked_path(name: str) -> Path:
    path = (NOTES_DIR / name).resolve()
    if not path.is_relative_to(NOTES_DIR):
        raise ValueError("That note is outside the notes folder")
    return path


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    path = checked_path(name)
    return path.read_text(encoding="utf-8")


if __name__ == "__main__":
    server.run()

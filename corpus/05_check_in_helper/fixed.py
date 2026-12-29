"""Fixed version: the helper raises, so the tool never reaches the file."""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


def require_inside(path: Path) -> None:
    if not path.is_relative_to(NOTES_DIR):
        raise ValueError("Outside the notes folder")


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    path = (NOTES_DIR / name).resolve()
    require_inside(path)
    return path.read_text(encoding="utf-8")


if __name__ == "__main__":
    server.run()

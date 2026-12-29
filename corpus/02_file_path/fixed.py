"""Fixed version: work out the real location first, then check it is inside the folder."""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    # resolve() must come first: is_relative_to() only compares text and ignores "..".
    path = (NOTES_DIR / name).resolve()
    if not path.is_relative_to(NOTES_DIR):
        raise ValueError("That note is outside the notes folder")
    return path.read_text(encoding="utf-8")


if __name__ == "__main__":
    server.run()

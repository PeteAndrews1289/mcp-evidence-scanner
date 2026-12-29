"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client.

The helper checks the path and returns it, but one way out skips the check.
"""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


def checked_path(name: str) -> Path:
    path = (NOTES_DIR / name).resolve()
    if path.is_file():
        return path  # "It already exists, so it must be one of ours."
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

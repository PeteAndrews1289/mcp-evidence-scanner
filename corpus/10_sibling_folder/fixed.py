"""Fixed version: the folder name has to be followed by a separator."""

import os
from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


def is_inside(path: str, folder: Path) -> bool:
    real = os.path.realpath(path)
    return real == str(folder) or real.startswith(str(folder) + os.sep)


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    path = os.path.join(NOTES_DIR, name)
    if not is_inside(path, NOTES_DIR):
        raise ValueError("That note is outside the notes folder")
    with open(path, encoding="utf-8") as file:
        return file.read()


if __name__ == "__main__":
    server.run()

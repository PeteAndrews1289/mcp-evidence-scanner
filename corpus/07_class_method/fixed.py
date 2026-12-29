"""Fixed version: the object checks every path before opening it."""

from pathlib import Path

from mcp.server import MCPServer

NOTES_DIR = Path("notes").resolve()
server = MCPServer("notes")


class NoteStore:
    def load(self, name: str) -> str:
        path = (NOTES_DIR / name).resolve()
        self.require_inside(path)
        return path.read_text(encoding="utf-8")

    def require_inside(self, path: Path) -> None:
        if not path.is_relative_to(NOTES_DIR):
            raise ValueError("That note is outside the notes folder")


store = NoteStore()


@server.tool()
def read_note(name: str) -> str:
    """Read one of the user's notes."""
    return store.load(name)


if __name__ == "__main__":
    server.run()

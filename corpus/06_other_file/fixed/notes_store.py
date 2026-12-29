"""Fixed version: refuses any path outside the notes folder."""

from pathlib import Path

NOTES_DIR = Path("notes").resolve()


def load_note(name: str) -> str:
    path = (NOTES_DIR / name).resolve()
    if not path.is_relative_to(NOTES_DIR):
        raise ValueError("That note is outside the notes folder")
    return path.read_text(encoding="utf-8")

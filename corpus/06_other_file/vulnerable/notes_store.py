"""DELIBERATELY VULNERABLE: opens whatever path the tool passes in."""

from pathlib import Path

NOTES_DIR = Path("notes").resolve()


def load_note(name: str) -> str:
    path = NOTES_DIR / name
    return path.read_text(encoding="utf-8")

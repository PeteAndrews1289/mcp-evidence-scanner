"""Fetch a repository to scan.

`scan` can be handed a folder, a git URL, or a GitHub `owner/name`. This turns the
latter two into a shallow clone in a temporary folder, and deletes it afterwards.

The clone is only ever read, never run: the scanner parses the files with `ast` and
imports nothing. We still neuter the repository's git hooks during the clone, because
a clone is the one git command that could otherwise run code a repository ships.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

_OWNER_NAME = re.compile(r"^[\w.-]+/[\w.-]+$")


class CloneError(Exception):
    """A repository could not be fetched."""


def repo_url(ref: str) -> str | None:
    """The git URL a reference points at, or None if it names a local folder instead.

    A plain `owner/name` is GitHub shorthand, but only when no such path exists:
    a real folder always wins, so scanning the working copy keeps working.
    """
    ref = ref.strip()
    if ref.startswith(("http://", "https://", "git@", "ssh://")):
        return ref
    if ref.startswith("github.com/"):
        return "https://" + ref
    if _OWNER_NAME.match(ref) and not Path(ref).exists():
        return f"https://github.com/{ref}"
    return None


def _make_writable(func, path, _exc):
    """rmtree callback: a freshly cloned .git leaves read-only files on Windows."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _remove(folder: Path) -> None:
    """Delete a tree, clearing read-only .git files. `onexc` is the 3.12+ name for `onerror`."""
    try:
        shutil.rmtree(folder, onexc=_make_writable)
    except TypeError:
        shutil.rmtree(folder, onerror=_make_writable)


@contextmanager
def cloned(url: str):
    """Shallow-clone `url` into a temporary folder, yield it, then delete it."""
    folder = Path(tempfile.mkdtemp(prefix="mcp-scan-"))
    try:
        result = subprocess.run(
            # core.hooksPath= stops the clone running any hook the repository ships.
            ["git", "-c", "core.hooksPath=", "clone", "--depth", "1", url, str(folder)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise CloneError(f"Could not clone {url}:\n{result.stderr.strip()}")
        yield folder
    finally:
        _remove(folder)

"""Fixed version: the helper takes a list of arguments and never starts a shell."""

import subprocess
from pathlib import Path

from mcp.server import MCPServer

REPO = Path.cwd()
server = MCPServer("git-details")


def run_command(command: list[str]) -> str:
    result = subprocess.run(command, cwd=REPO, capture_output=True, text=True)
    return result.stdout


@server.tool()
def show_commit(commit: str) -> str:
    """Show which files a commit changed."""
    return run_command(["git", "show", "--stat", "--end-of-options", commit, "--"])


if __name__ == "__main__":
    server.run()

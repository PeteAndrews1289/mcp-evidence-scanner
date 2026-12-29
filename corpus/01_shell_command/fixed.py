"""Fixed version: the input is one argument to git, and no shell ever reads it."""

import subprocess
from pathlib import Path

from mcp.server import MCPServer

REPO = Path.cwd()
server = MCPServer("git-history")


@server.tool()
def git_log(branch: str) -> str:
    """Show the five most recent commits on a branch."""
    # --end-of-options stops a "branch" such as --output=somefile being read as a git option.
    command = ["git", "log", "--oneline", "-n", "5", "--end-of-options", branch, "--"]
    result = subprocess.run(command, cwd=REPO, capture_output=True, text=True)
    return result.stdout


if __name__ == "__main__":
    server.run()

"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client.

Same bug as 01, but the dangerous call sits in a helper function.
"""

import subprocess
from pathlib import Path

from mcp.server import MCPServer

REPO = Path.cwd()
server = MCPServer("git-details")


def run_command(command: str) -> str:
    result = subprocess.run(command, shell=True, cwd=REPO, capture_output=True, text=True)
    return result.stdout


@server.tool()
def show_commit(commit: str) -> str:
    """Show which files a commit changed."""
    return run_command(f"git show --stat {commit}")


if __name__ == "__main__":
    server.run()

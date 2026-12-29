"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client."""

import subprocess
from pathlib import Path

from mcp.server import MCPServer

REPO = Path.cwd()
server = MCPServer("git-history")


@server.tool()
def git_log(branch: str) -> str:
    """Show the five most recent commits on a branch."""
    command = f"git log --oneline -n 5 {branch}"
    result = subprocess.run(command, shell=True, cwd=REPO, capture_output=True, text=True)
    return result.stdout


if __name__ == "__main__":
    server.run()

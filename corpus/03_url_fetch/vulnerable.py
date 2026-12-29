"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client."""

import httpx2
from mcp.server import MCPServer

server = MCPServer("docs-reader")


@server.tool()
def fetch_page(url: str) -> str:
    """Fetch a documentation page."""
    response = httpx2.get(url, follow_redirects=True)
    return response.text


if __name__ == "__main__":
    server.run()

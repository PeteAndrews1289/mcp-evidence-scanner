"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client."""

import httpx2
from mcp.server import MCPServer

ALLOWED_HOSTS = {"docs.python.org", "modelcontextprotocol.io"}
server = MCPServer("docs-reader")


@server.tool()
def fetch_page(url: str) -> str:
    """Fetch a documentation page."""
    target = httpx2.URL(url)
    if target.host not in ALLOWED_HOSTS:
        raise ValueError("That site is not on the allowed list")
    # The bug: if that site answers with a redirect, the new address is never checked.
    response = httpx2.get(target, follow_redirects=True)
    return response.text


if __name__ == "__main__":
    server.run()

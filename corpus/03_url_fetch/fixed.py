"""Fixed version: only named hosts, and no following redirects away from them."""

import httpx2
from mcp.server import MCPServer

ALLOWED_HOSTS = {"docs.python.org", "modelcontextprotocol.io"}
server = MCPServer("docs-reader")


@server.tool()
def fetch_page(url: str) -> str:
    """Fetch a documentation page."""
    # Check and fetch the same parsed object, so two parsers cannot disagree about the host.
    target = httpx2.URL(url)
    if target.scheme != "https" or target.host not in ALLOWED_HOSTS:
        raise ValueError("That site is not on the allowed list")
    response = httpx2.get(target, follow_redirects=False)
    return response.text


if __name__ == "__main__":
    server.run()

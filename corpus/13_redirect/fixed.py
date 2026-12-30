"""Fixed version: follows redirects itself, and checks every address on the way."""

import httpx2
from mcp.server import MCPServer

ALLOWED_HOSTS = {"docs.python.org", "modelcontextprotocol.io"}
server = MCPServer("docs-reader")


@server.tool()
def fetch_page(url: str) -> str:
    """Fetch a documentation page."""
    target = httpx2.URL(url)
    for _ in range(5):
        if target.host not in ALLOWED_HOSTS:
            raise ValueError("That site is not on the allowed list")
        response = httpx2.get(target, follow_redirects=False)
        if not response.has_redirect_location:
            return response.text
        target = target.join(response.headers["location"])
    raise ValueError("Too many redirects")


if __name__ == "__main__":
    server.run()

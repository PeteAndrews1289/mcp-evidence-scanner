"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client."""

import yaml

from mcp.server import MCPServer

server = MCPServer("prefs")


@server.tool()
def load_preferences(data: str) -> str:
    """Load a user's preferences from a YAML document."""
    # FLAW: the full loader builds arbitrary Python objects, so a crafted
    # document (e.g. !!python/object/apply:...) runs code during parsing.
    prefs = yaml.unsafe_load(data)
    return f"loaded {len(prefs)} preferences" if isinstance(prefs, dict) else "loaded preferences"


if __name__ == "__main__":
    server.run()

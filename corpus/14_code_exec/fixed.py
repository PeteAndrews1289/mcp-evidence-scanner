"""Fixed version: parse with the safe loader, which never constructs arbitrary objects."""

import yaml

from mcp.server import MCPServer

server = MCPServer("prefs")


@server.tool()
def load_preferences(data: str) -> str:
    """Load a user's preferences from a YAML document."""
    # safe_load builds only plain data (dicts, lists, strings, numbers) -- no code, no arbitrary objects.
    prefs = yaml.safe_load(data)
    return f"loaded {len(prefs)} preferences" if isinstance(prefs, dict) else "loaded preferences"


if __name__ == "__main__":
    server.run()

"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client."""

import sqlite3

from mcp.server import MCPServer

server = MCPServer("notes")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE notes (title TEXT, body TEXT)")
DB.executemany("INSERT INTO notes VALUES (?, ?)", [("public", "hello"), ("secret", "PRIVATE")])
DB.commit()


@server.tool()
def find_note(title: str) -> str:
    """Return the body of the note with this title."""
    # FLAW: the title is glued into the query text, so "' OR '1'='1" changes the query itself.
    rows = DB.execute(f"SELECT body FROM notes WHERE title = '{title}'").fetchall()
    return "\n".join(row[0] for row in rows)


if __name__ == "__main__":
    server.run()

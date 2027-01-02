"""Fixed version: pass the title as a bound parameter, so it is data and never query text."""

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
    # The query is a constant; the title rides in as a parameter, so the database never parses it as SQL.
    rows = DB.execute("SELECT body FROM notes WHERE title = ?", (title,)).fetchall()
    return "\n".join(row[0] for row in rows)


if __name__ == "__main__":
    server.run()

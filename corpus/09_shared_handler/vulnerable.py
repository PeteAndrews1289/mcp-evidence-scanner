"""DELIBERATELY VULNERABLE test server. Never connect it to a real MCP client.

Same bug as 02, but built on the SDK's low-level Server. Nothing is marked as a tool:
one handler receives every call and looks up the function to run.
"""

from pathlib import Path

from mcp import types
from mcp.server.lowlevel import Server

NOTES_DIR = Path("notes").resolve()


def read_note(name: str) -> str:
    path = NOTES_DIR / name
    return path.read_text(encoding="utf-8")


HANDLERS = {"read_note": read_note}


async def list_tools(ctx, params):
    schema = {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}
    return types.ListToolsResult(tools=[types.Tool(name="read_note", input_schema=schema)])


async def call_tool(ctx, params):
    try:
        text, failed = HANDLERS[params.name](**params.arguments), False
    except (OSError, ValueError) as error:
        text, failed = str(error), True
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=failed)


server = Server("notes", on_list_tools=list_tools, on_call_tool=call_tool)

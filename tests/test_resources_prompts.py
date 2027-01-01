"""Resources and prompts take client-controlled input too, so the scanner checks them like tools.

A resource's parameters are filled from its URI template; a prompt's from the client; the low-level
read_resource / get_prompt handlers receive the request directly.
"""

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project


def scan(source):
    return scan_project(Project({"server.py": source}))


def found(result):
    return {(report.tool, report.rule) for report in result.reports if report.kind == "vulnerability"}


def test_a_resource_uri_parameter_is_input():
    result = scan('import os\n@mcp.resource("note://{name}")\ndef read_note(name: str):\n    return open(name).read()\n')
    assert ("read_note", "file-path") in found(result)
    assert result.tools == 1


def test_a_prompt_argument_is_input():
    result = scan('import subprocess\n@mcp.prompt()\ndef run(cmd: str):\n    subprocess.run(cmd, shell=True)\n')
    assert ("run", "shell-command") in found(result)
    assert result.tools == 1


def test_the_low_level_read_resource_handler_is_covered():
    result = scan('import os\n@server.read_resource()\ndef handler(uri: str):\n    return open(uri).read()\n')
    assert ("handler", "file-path") in found(result)


def test_the_low_level_get_prompt_handler_is_covered():
    result = scan('import os\n@server.get_prompt()\ndef handler(name: str, arguments: dict):\n    return open(name).read()\n')
    assert ("handler", "file-path") in found(result)


def test_a_static_resource_has_no_input():
    result = scan('@mcp.resource("config://app")\ndef get_config():\n    return {"ok": True}\n')
    assert result.tools == 1
    assert found(result) == set()

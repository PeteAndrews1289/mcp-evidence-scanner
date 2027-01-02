"""Tool input that reaches code execution: eval/exec, pickle/marshal deserialization, unsafe yaml."""

import pytest

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project


def scan(body, imports=""):
    source = f"{imports}@mcp.tool()\ndef run(x: str):\n    {body}\n"
    return scan_project(Project({"server.py": source}))


def rules(result):
    return [(r.tool, r.rule) for r in result.reports if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "body, imports",
    [
        ("return eval(x)", ""),
        ("exec(x)", ""),
        ("return pickle.loads(x)", "import pickle\n"),
        ("return pickle.load(x)", "import pickle\n"),
        ("return marshal.loads(x)", "import marshal\n"),
        ("return yaml.unsafe_load(x)", "import yaml\n"),
        ("return yaml.full_load(x)", "import yaml\n"),
        ("return yaml.load(x)", "import yaml\n"),
        ("return yaml.load(x, Loader=yaml.Loader)", "import yaml\n"),
    ],
)
def test_code_execution_is_flagged(body, imports):
    assert rules(scan(body, imports)) == [("run", "code-exec")]


@pytest.mark.parametrize(
    "body, imports",
    [
        ("import ast\n    return ast.literal_eval(x)", ""),  # the safe sibling of eval
        ("import json\n    return json.loads(x)", ""),       # json never runs code
        ("return yaml.safe_load(x)", "import yaml\n"),        # safe loader by name
        ("return yaml.load(x, Loader=yaml.SafeLoader)", "import yaml\n"),  # safe loader by argument
    ],
)
def test_safe_siblings_are_not_flagged(body, imports):
    assert rules(scan(body, imports)) == []

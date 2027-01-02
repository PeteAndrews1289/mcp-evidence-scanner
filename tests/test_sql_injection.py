"""Tool input built into a SQL query string. A bound parameter is the fix, and must not be flagged."""

import pytest

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project


def scan(body):
    source = f"@mcp.tool()\ndef run(x: str):\n    {body}\n"
    return scan_project(Project({"server.py": source}))


def rules(result):
    return [(r.tool, r.rule) for r in result.reports if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "body",
    [
        "return cursor.execute('SELECT * FROM t WHERE a = ' + x).fetchall()",
        "return cursor.execute(f'SELECT * FROM t WHERE a = {x}').fetchall()",
        "return cursor.execute('SELECT * FROM t WHERE a = %s' % x).fetchall()",
        "return cursor.execute('SELECT * FROM t WHERE a = {}'.format(x)).fetchall()",
        "cursor.executemany('INSERT INTO t VALUES (' + x + ')', [])",
        "q = 'SELECT ' + x\n    return cursor.execute(q).fetchall()",
    ],
)
def test_query_built_from_input_is_flagged(body):
    assert rules(scan(body)) == [("run", "sql-injection")]


@pytest.mark.parametrize(
    "body",
    [
        "return cursor.execute('SELECT * FROM t WHERE a = ?', (x,)).fetchall()",   # bound parameter
        "return cursor.execute('SELECT * FROM t WHERE a = %s', (x,)).fetchall()",  # bound parameter, %s style
        "return cursor.execute('SELECT 1').fetchall()",                           # constant query
    ],
)
def test_bound_parameter_is_not_flagged(body):
    assert rules(scan(body)) == []

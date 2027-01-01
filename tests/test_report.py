"""The Markdown report `scan --report` writes mirrors the terminal findings."""

from mcp_evidence.__main__ import scan_command

TOOL = "import os\n@server.tool()\ndef run(name: str):\n    os.system(name)\n"


def test_a_report_leads_with_the_verdict_and_lists_the_finding(tmp_path):
    (tmp_path / "server.py").write_text(TOOL)
    out = tmp_path / "report.md"
    assert scan_command(tmp_path, report_to=out) == 1
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# MCP evidence scan")
    assert "## Verdict" in text and "likely real" in text
    assert "## Findings" in text
    assert "shell-command in `run`" in text
    assert "os.system(name)" in text


def test_a_report_says_when_the_scanner_was_blind(tmp_path):
    (tmp_path / "server.py").write_text("VERSION = '1.0'\n")  # no tools at all
    out = tmp_path / "report.md"
    scan_command(tmp_path, report_to=out)
    text = out.read_text(encoding="utf-8")
    assert "BLIND" in text or "Partly blind" in text


def test_no_report_is_written_without_the_flag(tmp_path):
    (tmp_path / "server.py").write_text(TOOL)
    scan_command(tmp_path)
    assert list(tmp_path.glob("*.md")) == []

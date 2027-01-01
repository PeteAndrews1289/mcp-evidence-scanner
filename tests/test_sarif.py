"""The SARIF a scan writes with --sarif: valid shape, honest levels and suppressions."""

import json

from mcp_evidence.__main__ import decide_command, scan_command

TOOL = "import os\n@server.tool()\ndef run(name: str):\n    os.system(name)\n"


def _sarif(tmp_path, **kwargs):
    out = tmp_path / "out.sarif"
    scan_command(tmp_path, sarif_to=out, **kwargs)
    return json.loads(out.read_text(encoding="utf-8"))


def test_a_high_confidence_finding_is_an_error_with_a_fingerprint(tmp_path):
    (tmp_path / "server.py").write_text(TOOL)
    run = _sarif(tmp_path)["runs"][0]
    assert run["tool"]["driver"]["name"] == "mcp-evidence"
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["shell-command"]
    [result] = run["results"]
    assert result["ruleId"] == "shell-command"
    assert result["level"] == "error"                       # high confidence
    assert result["partialFingerprints"]["mcpEvidence/v1"]
    assert result["properties"]["dataFlow"]                 # the taint path travels with it
    assert "suppressions" not in result


def test_a_dismissed_finding_is_a_suppressed_result(tmp_path):
    (tmp_path / "server.py").write_text(TOOL)
    log = tmp_path / "log.jsonl"
    decide_command(tmp_path, "server.py:4", "false-alarm", "not registered", log, None)
    [result] = _sarif(tmp_path, log=log)["runs"][0]["results"]
    assert result["suppressions"][0]["kind"] == "external"
    assert "not registered" in result["suppressions"][0]["justification"]
    assert result["properties"]["kind"] == "dismissed"


def test_a_blind_scan_reports_it_as_a_notification(tmp_path):
    (tmp_path / "server.py").write_text("VERSION = '1.0'\n")  # no tools
    run = _sarif(tmp_path)["runs"][0]
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is True
    texts = " ".join(note["message"]["text"] for note in invocation["toolExecutionNotifications"])
    assert "No tools were found" in texts


def test_it_is_sarif_2_1_0(tmp_path):
    (tmp_path / "server.py").write_text(TOOL)
    doc = _sarif(tmp_path)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")

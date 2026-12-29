"""A decision is remembered with its reason, and stops counting as soon as the code changes."""

import json

import pytest

from mcp_evidence.__main__ import decide_command, main, scan_command

SERVER = "from store import load\n\n@server.tool()\ndef read(name: str):\n    return load(name)\n"
STORE = "def load(name):\n    return open(name).read()\n"


@pytest.fixture
def server(tmp_path):
    folder = tmp_path / "server"
    folder.mkdir()
    (folder / "server.py").write_text(SERVER)
    (folder / "store.py").write_text(STORE)
    (folder / "other.py").write_text("A = 1\n")
    return folder


@pytest.fixture
def log(tmp_path):
    return tmp_path / "decisions.jsonl"


def decide(server, log, verdict="false-alarm", reason="only run by me", place="store.py:2", rule=None):
    return decide_command(server, place, verdict, reason, log, rule)


@pytest.mark.parametrize("verdict", ["false-alarm", "intended"])
def test_a_dismissed_finding_is_listed_but_does_not_count(server, log, capsys, verdict):
    assert scan_command(server, log) == 1
    assert decide(server, log, verdict) == 0
    capsys.readouterr()
    assert scan_command(server, log) == 0
    output = capsys.readouterr().out
    assert "VULNERABLE" not in output
    assert "dismissed file-path in store.py:2 (confidence: high)" in output
    assert f"{verdict} (" in output and "only run by me" in output
    assert "Vulnerabilities: 0. Dismissed by you: 1." in output


def test_a_real_finding_stays(server, log, capsys):
    decide(server, log, "real", "reported to the author")
    assert scan_command(server, log) == 1
    assert "you said: real" in capsys.readouterr().out


@pytest.mark.parametrize(
    "file, text",
    [
        ("store.py", STORE + "\n# edited"),  # the file with the finding
        ("store.py", "\n" + STORE),  # the same line, further down
        ("server.py", SERVER.replace("load(name)", "load(name + '')")),  # a file on the way there
        ("server.py", SERVER + "@server.tool()\ndef two(name: str):\n    return load(name)\n"),
        ("new.py", "from store import load\n@server.tool()\ndef two(name: str):\n    return load(name)\n"),
    ],
)
def test_the_finding_comes_back_when_the_code_changes(server, log, capsys, file, text):
    decide(server, log)
    (server / file).write_text(text)
    capsys.readouterr()
    assert scan_command(server, log) == 1
    output = capsys.readouterr().out
    assert "VULNERABLE" in output
    assert "LOOK AGAIN, the code has changed since you said: false-alarm" in output
    assert "only run by me" in output


def test_an_unrelated_change_keeps_the_decision(server, log):
    decide(server, log)
    (server / "other.py").write_text("A = 2\n")
    assert scan_command(server, log) == 0


def test_a_decision_covers_one_line_only(server, log):
    (server / "store.py").write_text("def load(name):\n    open(name)\n    open(name)\n")
    decide(server, log)
    assert scan_command(server, log) == 1
    decide(server, log, place="store.py:3")
    assert scan_command(server, log) == 0


def test_the_latest_decision_wins_and_the_earlier_one_is_kept(server, log):
    decide(server, log)
    decide(server, log, "real", "I was wrong")
    assert scan_command(server, log) == 1
    assert [json.loads(line)["reason"] for line in log.read_text().splitlines()] == ["only run by me", "I was wrong"]


def test_the_log_says_what_the_scanner_thought(server, log):
    decide(server, log)
    [decision] = [json.loads(line) for line in log.read_text().splitlines()]
    assert decision["confidence"] == "high"
    assert decision["tools"] == ["read"]
    assert "../" in decision["scanner_said"]


def test_a_server_cannot_dismiss_its_own_findings(server, capsys):
    decide(server, server / "decisions.jsonl")
    assert scan_command(server) == 1


@pytest.mark.parametrize("change", [{"reason": "  "}, {"place": "store.py:1"}, {"rule": "url-fetch"}])
def test_a_decision_that_makes_no_sense_is_refused(server, log, monkeypatch, change):
    args = {"place": "store.py:2", "reason": "fine", "rule": "file-path"} | change
    monkeypatch.setattr("sys.argv", [
        "mcp-evidence", "decide", str(server), args["place"], "--verdict", "intended", "--reason", args["reason"],
        "--rule", args["rule"], "--decisions", str(log),
    ])
    assert main() == 2
    assert not log.exists()


@pytest.mark.parametrize("damage", ["not json", "[]", "{}", '{"verdict": "false-alarm"}'])
def test_a_damaged_log_is_an_error(server, log, monkeypatch, damage):
    decide(server, log)
    log.write_text(log.read_text() + damage + "\n")
    monkeypatch.setattr("sys.argv", ["mcp-evidence", "scan", str(server), "--decisions", str(log)])
    assert main() == 2


def test_a_log_that_does_not_exist_yet_is_mentioned(server, log, capsys):
    assert scan_command(server, log) == 1
    assert "No decisions yet" in capsys.readouterr().out

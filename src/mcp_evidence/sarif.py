"""A scan written as SARIF 2.1.0, the format GitHub code scanning, IDEs and CI gates read.

It carries the same findings as the report, mapped to SARIF's own ideas:
- confidence becomes a level (high->error, medium->warning, low->note);
- a finding you dismissed, or one a review settled, is a *suppressed* result, so it still
  appears but does not fail a gate -- the honest equivalent of our decisions log;
- the blind spots become execution notifications, the tool telling the reader what it could
  not see, so "no results" is never mistaken for "nothing is wrong".
"""

from __future__ import annotations

from .sinks import CODE_EXEC, FILE, SHELL, SQL, URL

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/PeteAndrews1289/mcp-evidence-scanner"

_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
_RULE_TEXT = {
    SHELL: "Tool input reaches a shell command.",
    FILE: "Tool input reaches a file path.",
    URL: "Tool input reaches a URL that is fetched.",
    CODE_EXEC: "Tool input reaches code execution (eval/exec or unsafe deserialization).",
    SQL: "Tool input is built into a SQL query instead of passed as a bound parameter.",
    "hidden-text": "A tool description hides text from a person reading it.",
    "injected-instruction": "A tool description gives the model instructions, not a description.",
}


def _location(finding):
    return [{
        "physicalLocation": {
            "artifactLocation": {"uri": finding.file.replace("\\", "/")},
            "region": {"startLine": finding.line},
        }
    }]


def _result(finding, project, *, level=None, kind="vulnerability", suppression=None):
    best = finding.best
    result = {
        "ruleId": finding.rule,
        "level": level or _LEVEL.get(best.confidence, "warning"),
        "message": {"text": f"{best.why} Reaches: {best.code}"},
        "locations": _location(finding),
        "partialFingerprints": {"mcpEvidence/v1": finding.fingerprint(project)},
        "properties": {
            "kind": kind,
            "confidence": best.confidence,
            "tools": finding.tools,
            "dataFlow": list(best.steps),
        },
    }
    if suppression is not None:
        result["suppressions"] = [{"kind": "external", "justification": suppression}]
    return result


def _concern_result(concern):
    return {
        "ruleId": concern.rule,
        "level": _LEVEL.get(concern.confidence, "warning"),
        "message": {"text": f"{concern.why} In the description of {concern.tool}: {concern.snippet}"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": concern.file.replace("\\", "/")},
                "region": {"startLine": concern.line},
            }
        }],
        "partialFingerprints": {"mcpEvidence/v1": concern.fingerprint},
        "properties": {"kind": "description", "confidence": concern.confidence, "tool": concern.tool},
    }


def document(shown, project, result, open_findings, capabilities, dismissed, settled, concerns=()) -> dict:
    """Build the SARIF document from the pieces the scan already worked out."""
    results = []
    for finding in open_findings:
        results.append(_result(finding, project))
    for concern in concerns:
        results.append(_concern_result(concern))
    for finding in capabilities:
        entry = _result(finding, project, level="note", kind="capability")
        entry["message"]["text"] = f"Intended access, not a bug: {finding.best.why} Reaches: {finding.best.code}"
        results.append(entry)
    for finding, decision in dismissed:
        results.append(_result(finding, project, kind="dismissed",
                               suppression=f"{decision['verdict']} ({decision['date']}): {decision['reason']}"))
    for (rule, functions), findings in settled.items():
        names = " or ".join(f"{file}:{name}" for file, name in functions)
        for finding in findings:
            results.append(_result(finding, project, kind="settled",
                                   suppression=f"settled by your review of {names}"))

    rule_ids = sorted({entry["ruleId"] for entry in results})
    rules = [{
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": _RULE_TEXT.get(rule_id, rule_id)},
    } for rule_id in rule_ids]

    notifications = []
    if not result.tools:
        notifications.append({"level": "warning",
                              "message": {"text": "No tools were found, so nothing was checked."}})
    if result.unknown_tools:
        notifications.append({"level": "note",
                              "message": {"text": f"{len(result.unknown_tools)} tool registrations were not understood."}})
    if result.unknown_calls:
        notifications.append({"level": "note",
                              "message": {"text": f"{len(result.unknown_calls)} calls receive tool input but could not be followed."}})

    invocation = {"executionSuccessful": True}
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "mcp-evidence", "informationUri": INFORMATION_URI, "rules": rules}},
            "results": results,
            "invocations": [invocation],
            "properties": {
                "scanned": str(shown),
                "toolsFound": result.tools,
                "blindSpots": {
                    "unknownTools": len(result.unknown_tools),
                    "unknownCalls": len(result.unknown_calls),
                    "assumedHarmless": len(result.assumed_harmless),
                },
            },
        }],
    }

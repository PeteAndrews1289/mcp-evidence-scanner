"""Remember what a person decided about a finding, and why.

Decisions are kept in a log with one JSON object per line. We only ever add to it, so changing your mind leaves
the earlier decision and its reason in place.

A decision holds only while the code it was about stays the same. If any file that the input passed through has
changed, or another tool now reaches the same line, the finding comes back along with your earlier reason.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from .scanner import Origin, Report

CONFIDENCE = ["high", "medium", "low"]
VERDICTS = {
    "false-alarm": "an attacker cannot use this",
    "intended": "the tool is meant to have this access",
    "real": "this needs fixing",  # stays in the list of findings
}
FIELDS = {"date", "verdict", "reason", "rule", "file", "line", "code", "fingerprint"}
# A review of a whole function, made by reviews.py and kept in the same log.
REVIEW_FIELDS = {"date", "verdict", "reason", "rule", "file", "function", "input", "makes_safe", "fingerprint"}


class DecisionError(Exception):
    pass


@dataclass
class Finding:
    """Every report about one line. Many tools can reach the same line, but it is one thing to fix."""

    kind: str
    rule: str
    file: str
    line: int
    reports: list[Report]

    @property
    def place(self):
        return self.rule, self.file, self.line

    @property
    def best(self):
        return min(self.reports, key=lambda r: (CONFIDENCE.index(r.confidence) if r.confidence else 0, len(r.steps)))

    @property
    def tools(self):
        return sorted({report.tool for report in self.reports})

    @property
    def origins(self) -> frozenset[Origin]:
        """Every place that puts together the value used here, over all the tools that reach this line."""
        return frozenset().union(*(report.origins for report in self.reports))

    def fingerprint(self, project):
        """Changes when any file that the input passed through changes, or when other tools reach this line."""
        used = {path for report in self.reports for path in report.files}
        sources = {module.path: module.lines for module in project.modules.values() if module.path in used}
        return hashlib.sha256(json.dumps([self.tools, sorted(sources.items())]).encode()).hexdigest()


def group(reports) -> list[Finding]:
    """One finding per line: vulnerabilities first, with the ones most likely to be real at the top."""
    found = {}
    for report in reports:
        found.setdefault((report.kind, report.rule, report.file, report.line), []).append(report)
    findings = [Finding(*key, reports) for key, reports in found.items()]
    last = len(CONFIDENCE)
    return sorted(findings, key=lambda f: CONFIDENCE.index(f.best.confidence) if f.kind == "vulnerability" else last)


def by_cause(findings) -> list[list[Finding]]:
    """Put findings together if the same kind of value, from exactly the same places, reaches all of them.

    This only changes how findings are listed. Each keeps its own confidence, and is counted and decided on its own.
    """
    causes = {}
    for finding in findings:
        # Low means the input only picks a value. That is a different problem from input that becomes part of it.
        only_picks = finding.best.confidence == "low"
        causes.setdefault((finding.rule, finding.origins, only_picks), []).append(finding)
    return list(causes.values())


def read(path: Path) -> list[dict]:
    """Read the log, oldest decision first. A damaged log is an error, never "no decisions"."""
    decisions = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError) as error:
        raise DecisionError(f"Cannot read decisions: {error}") from error
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            decision = json.loads(line)
        except ValueError:
            decision = None
        if not isinstance(decision, dict) or not _is_complete(decision):
            raise DecisionError(f"{path} line {number} is not a decision")
        decisions.append(decision)
    return decisions


def _is_complete(entry):
    if "function" in entry:
        return REVIEW_FIELDS <= entry.keys() and entry["verdict"] in ("works", "broken")
    return FIELDS <= entry.keys() and entry["verdict"] in VERDICTS


def look_up(decisions, finding, project):
    """Return (the latest decision about this line, whether it still holds), or (None, False)."""
    fingerprint, earlier = finding.fingerprint(project), None
    for decision in reversed(decisions):
        if "function" in decision:
            continue
        if (decision["rule"], decision["file"]) != (finding.rule, finding.file):
            continue
        if decision["line"] == finding.line and decision["fingerprint"] == fingerprint:
            return decision, True
        if decision["code"] == finding.best.code:
            earlier = earlier or decision
    return earlier, False


def record(path: Path, finding, project, verdict, reason):
    if not reason.strip():
        raise DecisionError("A decision needs a reason, so that someone can check it later")
    decision = {
        "date": date.today().isoformat(),
        "verdict": verdict,
        "reason": reason.strip(),
        "rule": finding.rule,
        "file": finding.file,
        "line": finding.line,
        "code": finding.best.code,
        "tools": finding.tools,
        "confidence": finding.best.confidence,
        "scanner_said": finding.best.why,
        "fingerprint": finding.fingerprint(project),
    }
    append(path, decision)


def append(path: Path, entry):
    with path.open("a", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(entry) + "\n")

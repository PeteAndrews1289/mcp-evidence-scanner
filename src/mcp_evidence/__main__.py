"""Command line: `scan` reports on a server, `decide` records your verdict, `evaluate` scores the scanner itself."""

import argparse
import sys
from collections import Counter
from pathlib import Path

from . import decisions
from .evaluate import evaluate
from .project import Project
from .scanner import scan_project

SHOW_AT_MOST = 10
LONGEST_CAUSE = 80


def read_target(target: Path) -> Project | None:
    if not target.exists():
        print(f"No such file or folder: {target}", file=sys.stderr)
        return None
    project = Project.read(target)
    if not project.modules and not project.unreadable:
        print(f"No Python files in {target}", file=sys.stderr)
        return None
    return project


def scan_command(target: Path, log: Path | None = None) -> int:
    """Exit code: 0 nothing found, 1 vulnerabilities, 2 a file could not be scanned, 3 blind spots.

    Findings that a person has dismissed do not count, but they are still listed.
    """
    project = read_target(target)
    if not project:
        return 2
    known = []
    if log and log.exists():
        known = decisions.read(log)
    elif log:
        print(f"No decisions yet in {log}\n")

    result = scan_project(project)
    capabilities, open_findings, dismissed, notes = [], [], [], {}
    for finding in decisions.group(result.reports):
        if finding.kind == "capability":
            capabilities.append(finding)
            continue
        decision, holds = decisions.look_up(known, finding, project)
        if holds and decision["verdict"] != "real":
            dismissed.append((finding, decision))
            continue
        open_findings.append(finding)
        if decision:
            said = "you said" if holds else "LOOK AGAIN, the code has changed since you said"
            notes[id(finding)] = f"{said}: {describe(decision)}"
    causes = decisions.by_cause(open_findings)
    for findings in causes:
        print_cause(findings, notes)
    for finding in capabilities:
        print(f"capability {finding.rule} in {name_tools(finding)}, {finding.file}:{finding.line}: {finding.best.why}")
    for finding, decision in dismissed:
        level = finding.best.confidence
        print(f"dismissed {finding.rule} in {finding.file}:{finding.line} (confidence: {level}): {describe(decision)}")
    for path, error in project.unreadable.items():
        print(f"NOT SCANNED {path}: {error}")

    files = len(project.modules) + len(project.unreadable)
    counts = Counter(finding.best.confidence for finding in open_findings)
    vulnerabilities = len(open_findings)
    split = ", ".join(f"{counts[level]} {level}" for level in decisions.CONFIDENCE if counts[level])
    print(
        f"\nFiles: {files}. Tools found: {result.tools}. Vulnerabilities: {vulnerabilities}{f' ({split})' if split else ''}."
        + (f" Separate causes: {len(causes)}." if len(causes) < vulnerabilities else "")
        + (f" Dismissed by you: {len(dismissed)}." if dismissed else "")
    )
    print_blind_spots(result, len(project.unreadable))
    print_assumptions(result.assumed_harmless)
    if project.unreadable:
        return 2
    return 1 if vulnerabilities else 3 if result.has_blind_spots else 0


def print_cause(findings, notes):
    """Explain the finding most likely to be real in full, then list every other line with the same cause."""
    first, *others = findings
    example = first.best
    print(f"VULNERABLE {first.rule} in {name_tools(first)} (confidence: {example.confidence})")
    print(f"  {first.file}:{first.line}: {example.code}")
    print(f"  path: {' -> '.join(example.steps)}")
    print(f"  why:  {example.why}")
    if id(first) in notes:
        print(f"  {notes[id(first)]}")
    if not others:
        return
    places = []
    for origin in sorted(first.origins):
        name = origin.name if len(origin.name) <= LONGEST_CAUSE else origin.name[:LONGEST_CAUSE] + "..."
        places.append(f"{name} ({origin.file}:{origin.line})")
    more = f" and {len(places) - SHOW_AT_MOST} other places" if len(places) > SHOW_AT_MOST else ""
    print(f"  same cause, {len(others)} more: the value comes from {', '.join(places[:SHOW_AT_MOST])}{more}")
    for finding in others:
        print(f"    {finding.file}:{finding.line} ({finding.best.confidence}, {name_tools(finding)}): {finding.best.code}")
        if id(finding) in notes:
            print(f"      {notes[id(finding)]}")


def name_tools(finding):
    tools = finding.tools
    return f"tool {tools[0]}" + (f" and {len(tools) - 1} more" if len(tools) > 1 else "")


def describe(decision):
    return f"{decision['verdict']} ({decision['date']}): {decision['reason']}"


def decide_command(target: Path, place: str, verdict: str, reason: str, log: Path, rule: str | None) -> int:
    """Record a decision about one finding. We scan again first, so the decision is about the code as it is now."""
    project = read_target(target)
    if not project:
        return 2
    if log.exists():
        decisions.read(log)  # do not add to a damaged log
    findings = [f for f in decisions.group(scan_project(project).reports) if f.kind == "vulnerability"]
    matches = [f for f in findings if f"{f.file}:{f.line}" == place.replace("\\", "/") and rule in (None, f.rule)]
    if len(matches) != 1:
        print(f"{'Several findings' if matches else 'No finding'} at {place}", file=sys.stderr)
        if matches:
            print(f"Add --rule with one of: {', '.join(f.rule for f in matches)}", file=sys.stderr)
        return 2
    decisions.record(log, matches[0], project, verdict, reason)
    print(f"Recorded in {log}: {place} is {verdict} ({decisions.VERDICTS[verdict]})")
    return 0


def print_blind_spots(result, unreadable):
    if not result.has_blind_spots and not unreadable:
        print("No blind spots noticed in the tools that were found.")
        return
    print("\nINCOMPLETE: this server could have vulnerabilities the scanner cannot see.")
    if unreadable:
        print(f"- {unreadable} files could not be scanned.")
    if not result.tools:
        print("- No tools were found, so nothing was checked.")
    for title, spots in (
        ("tool registrations were not understood", result.unknown_tools),
        ("calls receive tool input but could not be followed", result.unknown_calls),
    ):
        if spots:
            print(f"- {len(spots)} {title}:")
            counts = Counter(spot.code for spot in spots)
            for code, count in counts.most_common(SHOW_AT_MOST):
                first = next(spot for spot in spots if spot.code == code)
                print(f"    {code} ({first.file}:{first.line}{f' and {count - 1} more' if count > 1 else ''})")
            if len(counts) > SHOW_AT_MOST:
                print(f"    ...and {len(counts) - SHOW_AT_MOST} others")


def print_assumptions(spots):
    """`x.get()` is nearly always a dictionary, so listing every one would bury the rest. Say what we assumed instead."""
    if not spots:
        return
    counts = Counter(spot.code.removesuffix("()").rpartition(".")[2] for spot in spots)
    names = ", ".join(f"{name}() {count}" for name, count in counts.most_common(SHOW_AT_MOST))
    more = f" and {len(counts) - SHOW_AT_MOST} other names" if len(counts) > SHOW_AT_MOST else ""
    print(f"Assumed harmless: {len(spots)} calls on values that hold tool input: {names}{more}.")
    print("  Everyday Python objects have methods with these names, but so do this project's own classes.")


def evaluate_command(corpus: Path) -> int:
    score = evaluate(corpus)

    def show(name, value, top, bottom):
        print(f"{name}: " + ("n/a" if value is None else f"{value:.0%} ({top} of {bottom})"))

    hits = len(score.correct)
    show("Precision", score.precision, hits, hits + len(score.false_alarms))
    show("Recall   ", score.recall, hits, hits + len(score.missed))
    for title, items in (("Missed", score.missed), ("False alarm", score.false_alarms)):
        for server, rule, tool in sorted(items):
            print(f"{title}: {rule} in {server} (tool {tool})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="mcp-evidence", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan a Python MCP server")
    scan.add_argument("target", type=Path)
    # Never looked for automatically: a server could ship a file that dismisses its own vulnerabilities.
    scan.add_argument("--decisions", type=Path, metavar="FILE", help="your log of earlier decisions")
    decide = commands.add_parser("decide", help="record what you decided about a finding, and why")
    decide.add_argument("target", type=Path)
    decide.add_argument("place", help="the finding, such as server.py:12")
    decide.add_argument("--verdict", required=True, choices=decisions.VERDICTS)
    decide.add_argument("--reason", required=True)
    decide.add_argument("--decisions", type=Path, metavar="FILE", required=True)
    decide.add_argument("--rule", help="needed if one line has several findings")
    commands.add_parser("evaluate", help="score against a labelled corpus").add_argument("corpus", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "scan":
            return scan_command(args.target, args.decisions)
        if args.command == "decide":
            return decide_command(args.target, args.place, args.verdict, args.reason, args.decisions, args.rule)
        return evaluate_command(args.corpus)
    except (decisions.DecisionError, OSError) as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

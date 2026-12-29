"""Command line: `scan` reports on a server, `evaluate` scores the scanner itself."""

import argparse
import sys
from collections import Counter
from pathlib import Path

from .evaluate import evaluate
from .project import Project
from .scanner import scan_project

SHOW_AT_MOST = 10
CONFIDENCE = ["high", "medium", "low"]


def scan_command(target: Path) -> int:
    """Exit code: 0 nothing found, 1 vulnerabilities, 2 a file could not be scanned, 3 blind spots."""
    if not target.exists():
        print(f"No such file or folder: {target}", file=sys.stderr)
        return 2
    project = Project.read(target)
    if not project.modules and not project.unreadable:
        print(f"No Python files in {target}", file=sys.stderr)
        return 2

    result = scan_project(project)
    # Many tools can reach the same line. That is one thing to fix, so show it once.
    findings = {}
    for report in result.reports:
        findings.setdefault((report.kind, report.rule, report.file, report.line), []).append(report)

    def best(reports):
        return min(reports, key=lambda report: (CONFIDENCE.index(report.confidence), len(report.steps)))

    # Vulnerabilities first, and the ones most likely to be real at the top.
    def order(finding):
        (kind, *_), reports = finding
        return CONFIDENCE.index(best(reports).confidence) if kind == "vulnerability" else len(CONFIDENCE)

    counts = Counter()
    for (kind, rule, file, line), reports in sorted(findings.items(), key=order):
        tools = sorted({report.tool for report in reports})
        named = f"tool {tools[0]}" + (f" and {len(tools) - 1} more" if len(tools) > 1 else "")
        if kind == "vulnerability":
            example = best(reports)
            counts[example.confidence] += 1
            print(f"VULNERABLE {rule} in {named} (confidence: {example.confidence})")
            print(f"  {file}:{line}: {example.code}")
            print(f"  path: {' -> '.join(example.steps)}")
            print(f"  why:  {example.why}")
        else:
            print(f"capability {rule} in {named}, {file}:{line}: {reports[0].why}")
    for path, error in project.unreadable.items():
        print(f"NOT SCANNED {path}: {error}")

    files = len(project.modules) + len(project.unreadable)
    vulnerabilities = counts.total()
    split = ", ".join(f"{counts[level]} {level}" for level in CONFIDENCE if counts[level])
    print(f"\nFiles: {files}. Tools found: {result.tools}. Vulnerabilities: {vulnerabilities}{f' ({split})' if split else ''}.")
    print_blind_spots(result, len(project.unreadable))
    if project.unreadable:
        return 2
    return 1 if vulnerabilities else 3 if result.has_blind_spots else 0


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
    commands.add_parser("scan", help="scan a Python MCP server").add_argument("target", type=Path)
    commands.add_parser("evaluate", help="score against a labelled corpus").add_argument("corpus", type=Path)
    args = parser.parse_args()
    return scan_command(args.target) if args.command == "scan" else evaluate_command(args.corpus)


if __name__ == "__main__":
    sys.exit(main())

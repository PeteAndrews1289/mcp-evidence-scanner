"""Command line: `scan` reports on a server, `evaluate` scores the scanner itself."""

import argparse
import sys
from pathlib import Path

from .evaluate import evaluate, read_source
from .scanner import scan_source

SKIP_FOLDERS = {".venv", "venv", "node_modules", ".git", "__pycache__", "site-packages"}


def scan_command(target: Path) -> int:
    """Exit code: 0 nothing found, 1 vulnerabilities found, 2 something could not be scanned."""
    if not target.exists():
        print(f"No such file or folder: {target}", file=sys.stderr)
        return 2
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*.py") if not SKIP_FOLDERS & set(p.relative_to(target).parts)
    )
    if not files:
        print(f"No Python files in {target}", file=sys.stderr)
        return 2

    vulnerabilities, unreadable = 0, 0
    for path in files:
        try:
            reports = scan_source(read_source(path))
        except (OSError, SyntaxError, ValueError) as error:
            unreadable += 1
            print(f"\n{path}\n  NOT SCANNED: {error}")
            continue
        if reports:
            print(f"\n{path}")
        for report in reports:
            if report.kind == "vulnerability":
                vulnerabilities += 1
                print(f"  VULNERABLE {report.rule} in tool {report.tool} (confidence: {report.confidence})")
                print(f"    line {report.line}: {report.code}")
                print(f"    path: {' -> '.join(report.steps)}")
                print(f"    why:  {report.why}")
            else:
                print(f"  capability {report.rule} in tool {report.tool}, line {report.line}: {report.why}")

    print(f"\nFiles: {len(files)}. Vulnerabilities: {vulnerabilities}. Not scanned: {unreadable}.")
    return 2 if unreadable else 1 if vulnerabilities else 0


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

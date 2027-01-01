"""Command line: `scan` reports on a server, `decide` records your verdict on a line and `review` on a checking function,
and `evaluate` scores the scanner itself."""

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

from . import decisions, descriptions, discover, fetch, report, reviews, sarif, survey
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


def scan_command(target: Path, log: Path | None = None, shown=None, report_to: Path | None = None, sarif_to: Path | None = None) -> int:
    """Exit code: 0 nothing found, 1 vulnerabilities, 2 a file could not be scanned, 3 blind spots.

    Findings that a person has dismissed, or that a function they reviewed takes care of, do not count.
    They are still listed.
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
    concerns = descriptions.find(project, result.tool_nodes)
    functions = reviews.latest(known)
    same_code = [review for review in functions if reviews.still_holds(review, project)]
    working = [review for review in same_code if review["verdict"] == "works"]
    # Scan with and without the reviews. The difference is what they settle, so nothing can disappear unnoticed.
    second = reviews.scan(project, working) if working else result
    remaining = {finding.place: finding for finding in decisions.group(second.reports) if finding.kind == "vulnerability"}
    capabilities, open_findings, dismissed, settled, notes = [], [], [], {}, {}
    for finding in decisions.group(result.reports):
        if finding.kind == "capability":
            capabilities.append(finding)
            continue
        decision, holds = decisions.look_up(known, finding, project)
        if holds and decision["verdict"] != "real":
            dismissed.append((finding, decision))
            continue
        if finding.place not in remaining and not holds:  # if you called this very line real, that wins
            used = set().union(*(second.trusted.get(tool, ()) for tool in finding.tools))
            settled.setdefault((finding.rule, tuple(sorted(used))), []).append(finding)
            continue
        finding = remaining.get(finding.place, finding)
        open_findings.append(finding)
        if decision:
            said = "you said" if holds else "LOOK AGAIN, the code has changed since you said"
            notes[id(finding)] = f"{said}: {describe(decision)}"
    open_findings.sort(key=lambda finding: decisions.CONFIDENCE.index(finding.best.confidence))
    causes = decisions.by_cause(open_findings)
    files = len(project.modules) + len(project.unreadable)
    print_headline(shown or target, files, result, open_findings, causes, dismissed, settled, concerns)
    for findings in causes:
        print_cause(findings, notes)
    for concern in concerns:
        print(f"DESCRIPTION {concern.rule} in tool {concern.tool} (confidence: {concern.confidence})")
        print(f"  {concern.file}:{concern.line}: {concern.snippet!r}")
        print(f"  why:  {concern.why}")
    for finding in capabilities:
        print(f"capability {finding.rule} in {name_tools(finding)}, {finding.file}:{finding.line}: {finding.best.why}")
    for finding, decision in dismissed:
        level = finding.best.confidence
        print(f"dismissed {finding.rule} in {finding.file}:{finding.line} (confidence: {level}): {describe(decision)}")
    print_settled(settled)
    print_reviews(functions, same_code, second)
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
        + (f" Settled by functions you reviewed: {sum(map(len, settled.values()))}." if settled else "")
        + (f" Description concerns: {len(concerns)}." if concerns else "")
    )
    print_blind_spots(result, len(project.unreadable))
    print_assumptions(result.assumed_harmless)
    if report_to:
        report_to.write_text(
            report.markdown(shown or target, files, result, open_findings, causes, capabilities, dismissed, settled, concerns),
            encoding="utf-8",
        )
        print(f"\nReport written to {report_to}")
    if sarif_to:
        document = sarif.document(shown or target, project, result, open_findings, capabilities, dismissed, settled, concerns)
        sarif_to.write_text(json.dumps(document, indent=2), encoding="utf-8")
        print(f"SARIF written to {sarif_to}")
    if project.unreadable:
        return 2
    if vulnerabilities or any(concern.confidence == "high" for concern in concerns):
        return 1
    return 3 if result.has_blind_spots else 0


def print_headline(target, files, result, open_findings, causes, dismissed, settled, concerns=()):
    """Lead with the answer: what was scanned, and a one-line verdict that never hides a blind spot.

    Printed before the detail so a reader sees the shape of the result first. It repeats what the
    footer counts; the footer stays because tools and tests read it, and a summary is worth saying twice.
    """
    names = {"high": "likely real", "medium": "to review", "low": "low confidence"}
    counts = Counter(finding.best.confidence for finding in open_findings)
    parts = [f"{counts[level]} {names[level]}" for level in decisions.CONFIDENCE if counts[level]]
    rule = "=" * 70
    print(rule)
    print(f"Scan of {target}")
    print(f"{files} Python file{'s' * (files != 1)}  |  {result.tools} tool{'s' * (result.tools != 1)} found")
    if open_findings:
        verdict = "  |  ".join(parts)
        if len(causes) < len(open_findings):
            verdict += f"  (from {len(causes)} root cause{'s' * (len(causes) != 1)})"
        print(f"Verdict: {verdict}")
    else:
        print("Verdict: nothing found in the code that could be read")
    aside = []
    if dismissed:
        aside.append(f"{len(dismissed)} dismissed by you")
    if settled:
        aside.append(f"{sum(map(len, settled.values()))} settled by your reviews")
    if aside:
        print("         " + "  |  ".join(aside))
    if concerns:
        high = sum(concern.confidence == "high" for concern in concerns)
        tail = f" ({high} likely real)" if high else ""
        print(f"Hidden instructions: {len(concerns)} in tool descriptions{tail} -- see DESCRIPTION below.")
    blind_tools, blind_calls = len(result.unknown_tools), len(result.unknown_calls)
    if not result.tools:
        print("BLIND: no tools were found, so nothing was checked -- '0 findings' here means 'could not see'.")
    elif blind_tools or blind_calls:
        bits = []
        if blind_tools:
            bits.append(f"{blind_tools} tool registration{'s' * (blind_tools != 1)} not understood")
        if blind_calls:
            bits.append(f"{blind_calls} call{'s' * (blind_calls != 1)} not followed")
        print(f"Partly blind: {' and '.join(bits)} -- there may be more the scanner cannot see.")
    print(rule)
    print()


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


def print_settled(settled):
    for (rule, functions), findings in settled.items():
        names = " or ".join(f"{file}:{name}" for file, name in functions)
        print(f"settled {rule}, {len(findings)} line{'s' if len(findings) > 1 else ''}, by your review of {names}:")
        for finding in findings:
            print(f"    {finding.file}:{finding.line} ({finding.best.confidence}, {name_tools(finding)}): {finding.best.code}")


def print_reviews(functions, same_code, second):
    """Say where every review stands, including the ones that no longer do anything."""
    used = set().union(*second.trusted.values())
    for review in functions:
        name = f"{review['file']}:{review['function']}"
        if review not in same_code:
            print(f"LOOK AGAIN at {name}. Its code has changed, so your review no longer counts: {describe(review)}")
            continue
        print(f"reviewed {name} for {review['rule']}: {describe(review)}")
        if review["verdict"] != "works":
            continue
        key = review["file"], review["function"]
        if key not in used:
            print("  No call is covered by this review.")
        skipped = sorted(second.not_covered.get(key, ()), key=lambda spot: (spot.file, spot.line))
        if skipped:
            places = ", ".join(f"{spot.file}:{spot.line}" for spot in skipped[:SHOW_AT_MOST])
            more = f" and {len(skipped) - SHOW_AT_MOST} more" if len(skipped) > SHOW_AT_MOST else ""
            print(f"  Not covered, because the call passes something other than just {review['input']}: {places}{more}")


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


def review_command(target: Path, place: str, log: Path, **answers) -> int:
    """Record what you concluded about one checking function."""
    project = read_target(target)
    if not project:
        return 2
    if log.exists():
        decisions.read(log)  # do not add to a damaged log
    file, _, name = place.replace("\\", "/").rpartition(":")
    review = reviews.make(project, file, name, **answers)
    reviews.record(log, review)
    print(f"Recorded in {log}: {place} {review['verdict']} ({reviews.VERDICTS[review['verdict']]})")
    print("Scan again to see which findings this settles.")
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


def survey_command(targets: list[str], from_file: Path | None, out: Path | None) -> int:
    """Scan many servers and print a worst-first leaderboard. Exit 1 if any server has a high-confidence finding."""
    gathered = list(targets)
    if from_file:
        gathered += [line.strip() for line in from_file.read_text(encoding="utf-8").splitlines()
                     if line.strip() and not line.strip().startswith("#")]
    if not gathered:
        print("Give at least one target, or --from FILE.", file=sys.stderr)
        return 2
    summaries = survey.run(gathered, out)
    print(survey.table(summaries))
    if out:
        (out / "leaderboard.md").write_text(survey.leaderboard_markdown(summaries), encoding="utf-8")
        print(f"\nPer-server reports and a leaderboard written to {out}")
    return 1 if any(s.ok and (s.taint["high"] or s.concern_high) for s in summaries) else 0


def discover_command(source: str, query: str, limit: int, out: Path | None) -> int:
    """Find newly published MCP servers and print them as `owner/name`, ready for `survey --from`."""
    token = os.environ.get("GITHUB_TOKEN") or None
    try:
        repos = discover.discover(github=source in ("both", "github"), pypi=source in ("both", "pypi"),
                                  query=query, limit=limit, token=token)
    except OSError as error:
        print(f"Could not reach a source: {error}", file=sys.stderr)
        return 2
    for repo in repos:
        print(repo)
    if out:
        out.write_text("\n".join(repos) + ("\n" if repos else ""), encoding="utf-8")
        print(f"\n{len(repos)} targets written to {out} -- scan them with: mcp-evidence survey --from {out}",
              file=sys.stderr)
    elif not repos:
        print("Nothing found. GitHub search is rate-limited without a GITHUB_TOKEN; try again or set one.", file=sys.stderr)
    return 0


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
    scan.add_argument("target", help="a folder, a git URL, or a GitHub owner/name")
    # Never looked for automatically: a server could ship a file that dismisses its own vulnerabilities.
    scan.add_argument("--decisions", type=Path, metavar="FILE", help="your log of earlier decisions")
    scan.add_argument("--report", type=Path, metavar="FILE", help="also write the findings as a Markdown file")
    scan.add_argument("--sarif", type=Path, metavar="FILE", help="also write the findings as SARIF 2.1.0")
    decide = commands.add_parser("decide", help="record what you decided about a finding, and why")
    decide.add_argument("target", type=Path)
    decide.add_argument("place", help="the finding, such as server.py:12")
    decide.add_argument("--verdict", required=True, choices=decisions.VERDICTS)
    decide.add_argument("--reason", required=True)
    decide.add_argument("--decisions", type=Path, metavar="FILE", required=True)
    decide.add_argument("--rule", help="needed if one line has several findings")
    review = commands.add_parser("review", help="record what you concluded about a checking function, and why")
    review.add_argument("target", type=Path)
    review.add_argument("place", help="the function, such as utils.py:check_path or store.py:Store.check_path")
    review.add_argument("--input", required=True, help="the parameter that receives tool input")
    review.add_argument(
        "--makes-safe", required=True, choices=["return", "input"],
        help="return: use what the function returns. input: the function raises an error if the input is bad",
    )
    review.add_argument("--rule", required=True, choices=reviews.RULES)
    review.add_argument("--verdict", required=True, choices=reviews.VERDICTS)
    review.add_argument("--reason", required=True)
    review.add_argument("--decisions", type=Path, metavar="FILE", required=True)
    commands.add_parser("evaluate", help="score against a labelled corpus").add_argument("corpus", type=Path)
    survey_cmd = commands.add_parser("survey", help="scan many servers and rank them worst-first")
    survey_cmd.add_argument("targets", nargs="*", help="folders, git URLs, or GitHub owner/name")
    survey_cmd.add_argument("--from", dest="from_file", type=Path, metavar="FILE", help="read targets from a file, one per line")
    survey_cmd.add_argument("--out", type=Path, metavar="DIR", help="also write a report and SARIF per server, and a leaderboard")
    disc = commands.add_parser("discover", help="find newly published MCP servers to scan")
    disc.add_argument("--source", choices=["both", "github", "pypi"], default="both")
    disc.add_argument("--query", default="mcp server language:python", help="the GitHub repository search")
    disc.add_argument("--limit", type=int, default=30, help="most repositories per source")
    disc.add_argument("--out", type=Path, metavar="FILE", help="write the targets to a file, one per line")
    args = parser.parse_args()
    try:
        if args.command == "scan":
            url = fetch.repo_url(args.target)
            if url:
                with fetch.cloned(url) as folder:
                    return scan_command(folder, args.decisions, shown=url, report_to=args.report, sarif_to=args.sarif)
            return scan_command(Path(args.target), args.decisions, report_to=args.report, sarif_to=args.sarif)
        if args.command == "decide":
            return decide_command(args.target, args.place, args.verdict, args.reason, args.decisions, args.rule)
        if args.command == "review":
            return review_command(
                args.target, args.place, args.decisions, given=args.input, makes_safe=args.makes_safe, rule=args.rule,
                verdict=args.verdict, reason=args.reason,
            )
        if args.command == "survey":
            return survey_command(args.targets, args.from_file, args.out)
        if args.command == "discover":
            return discover_command(args.source, args.query, args.limit, args.out)
        return evaluate_command(args.corpus)
    except (decisions.DecisionError, fetch.CloneError, OSError) as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

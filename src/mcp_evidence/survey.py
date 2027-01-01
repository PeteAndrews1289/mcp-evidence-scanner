"""Scan many servers and rank them, to triage a field of repositories down to the few worth reading.

The point is not to judge a server for you. It is to turn "here are three thousand MCP servers" into
"here are the handful with the most to check", using the same evidence the single-server scan prints:
how many high-confidence findings, how many hidden-instruction concerns, and how much the scanner could
not see. A server we are mostly blind to is its own kind of risk, so it is never quietly ranked as clean.

Scanning is static -- no server's code is ever run -- so pointing this at strangers' repositories is safe.
One repository that cannot be cloned or read must never stop the rest, so every target is caught on its own.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import decisions, descriptions, fetch, report, sarif
from .project import Project
from .scanner import scan_project

# Worst first. A server we cannot see into sorts above a clean one, but below one with real findings.
RISK_ORDER = ["HIGH", "review", "low", "blind", "clean", "error"]


@dataclass
class Summary:
    target: str
    shown: str = ""
    ok: bool = True
    error: str = ""
    tools: int = 0
    taint: Counter = field(default_factory=Counter)   # confidence -> count
    concern_high: int = 0
    concern_total: int = 0
    blind: bool = False
    blind_tools: int = 0
    blind_calls: int = 0

    @property
    def label(self) -> str:
        """A short name for the table: the final path part, or an owner/name or URL as given."""
        text = self.target
        if "/" in text or "\\" in text:
            return Path(text.replace("\\", "/")).name or text
        return text

    @property
    def risk(self) -> str:
        if not self.ok:
            return "error"
        if self.taint["high"] or self.concern_high:
            return "HIGH"
        if self.taint["medium"] or (self.concern_total and not self.concern_high):
            return "review"
        if self.taint["low"]:
            return "low"
        if self.blind:
            return "blind"
        return "clean"

    @property
    def sort_key(self):
        # Sorted with reverse=True, so larger is worse and comes first. ok=True (1) outranks a
        # failed scan (0), which sends errors to the bottom; then high findings, concerns, the rest.
        return (
            self.ok,
            self.taint["high"] + self.concern_high,
            self.taint["medium"],
            self.concern_total,
            self.taint["low"],
            self.blind_tools + self.blind_calls,
        )


def _slug(shown: str) -> str:
    """A safe, per-server filename stem from the last part of a path, URL or owner/name."""
    name = re.split(r"[\\/]", shown.rstrip("/\\"))[-1] or shown
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")[:80] or "server"


def summarize(shown: str, project: Project, out_dir: Path | None = None) -> Summary:
    """The risk of one already-loaded project. No cloning, no printing.

    If out_dir is given, write this server's full report and SARIF there while the files are on disk,
    so a survey that clones repositories never has to fetch any of them twice.
    """
    result = scan_project(project)
    grouped = decisions.group(result.reports)
    capabilities = [finding for finding in grouped if finding.kind == "capability"]
    open_findings = [finding for finding in grouped if finding.kind == "vulnerability"]
    open_findings.sort(key=lambda finding: decisions.CONFIDENCE.index(finding.best.confidence))
    concerns = descriptions.find(project, result.tool_nodes)

    if out_dir is not None:
        files = len(project.modules) + len(project.unreadable)
        causes = decisions.by_cause(open_findings)
        slug = _slug(shown)  # not with_suffix(): a version like 2.12.0 would lose its ".0"
        (out_dir / f"{slug}.md").write_text(
            report.markdown(shown, files, result, open_findings, causes, capabilities, [], {}, concerns),
            encoding="utf-8")
        (out_dir / f"{slug}.sarif").write_text(
            json.dumps(sarif.document(shown, project, result, open_findings, capabilities, [], {}, concerns), indent=2),
            encoding="utf-8")

    return Summary(
        target=shown, shown=shown, ok=True, tools=result.tools,
        taint=Counter(finding.best.confidence for finding in open_findings),
        concern_high=sum(concern.confidence == "high" for concern in concerns),
        concern_total=len(concerns),
        blind=result.has_blind_spots, blind_tools=len(result.unknown_tools), blind_calls=len(result.unknown_calls),
    )


def scan_one(target: str, out_dir: Path | None = None) -> Summary:
    """Resolve a target (a folder, a git URL, or a GitHub owner/name), scan it, and never raise."""
    try:
        url = fetch.repo_url(target)
        if url:
            with fetch.cloned(url) as folder:
                project = Project.read(folder)
                if not project.modules and not project.unreadable:
                    return Summary(target, url, ok=False, error="no Python files")
                summary = summarize(url, project, out_dir)
                summary.target = target
                return summary
        path = Path(target)
        if not path.exists():
            return Summary(target, target, ok=False, error="not a folder or a recognizable repo")
        project = Project.read(path)
        if not project.modules and not project.unreadable:
            return Summary(target, target, ok=False, error="no Python files")
        return summarize(str(path), project, out_dir)
    except (fetch.CloneError, OSError) as error:
        return Summary(target, target, ok=False, error=str(error)[:120])


def run(targets, out_dir: Path | None = None) -> list[Summary]:
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
    summaries = [scan_one(target, out_dir) for target in targets]
    summaries.sort(key=lambda summary: summary.sort_key, reverse=True)
    return summaries


def _taint(summary: Summary) -> str:
    return "/".join(str(summary.taint[level]) for level in decisions.CONFIDENCE)  # high/med/low


def table(summaries) -> str:
    """A fixed-width leaderboard for the terminal."""
    head = f"{'RISK':<7} {'TARGET':<40} {'TOOLS':>5} {'H/M/L':>9} {'DESC':>6}  BLIND"
    lines = [head, "-" * len(head)]
    for summary in summaries:
        if not summary.ok:
            lines.append(f"{'error':<7} {summary.label[:40]:<40} {'':>5} {'':>9} {'':>6}  {summary.error}")
            continue
        desc = f"{summary.concern_total}" + (f"({summary.concern_high})" if summary.concern_high else "")
        blind = f"{summary.blind_tools}t {summary.blind_calls}c" if summary.blind else "-"
        lines.append(
            f"{summary.risk:<7} {summary.label[:40]:<40} {summary.tools:>5} {_taint(summary):>9} {desc:>6}  {blind}"
        )
    counts = Counter(summary.risk for summary in summaries)
    tally = ", ".join(f"{counts[risk]} {risk}" for risk in RISK_ORDER if counts[risk])
    lines.append("-" * len(head))
    lines.append(f"{len(summaries)} scanned: {tally}")
    lines.append("DESC = hidden-instruction concerns (high in parentheses). H/M/L = taint findings by confidence.")
    return "\n".join(lines)


def leaderboard_markdown(summaries) -> str:
    out = ["# MCP survey\n", "Worst first. Scanning is static; no server's code was run.\n",
           "| Risk | Target | Tools | High | Med | Low | Concerns (high) | Blind |",
           "|---|---|--:|--:|--:|--:|--:|---|"]
    for summary in summaries:
        if not summary.ok:
            out.append(f"| error | `{summary.label}` | | | | | | {summary.error} |")
            continue
        blind = f"{summary.blind_tools} tools, {summary.blind_calls} calls" if summary.blind else "—"
        out.append(
            f"| {summary.risk} | `{summary.label}` | {summary.tools} | {summary.taint['high']} | "
            f"{summary.taint['medium']} | {summary.taint['low']} | {summary.concern_total} ({summary.concern_high}) | {blind} |"
        )
    return "\n".join(out) + "\n"

"""A scan written as Markdown, to save or share.

The same findings the terminal prints, as a file: the headline verdict, the blind-spot
caution, and the detail grouped by cause. It states no verdict the command would not also
print, so a saved report cannot quietly say more (or less) than the scan it came from.
"""

from __future__ import annotations

from collections import Counter
from datetime import date

from . import decisions


def _tools(finding) -> str:
    tools = finding.tools
    return f"`{tools[0]}`" + (f" and {len(tools) - 1} more" if len(tools) > 1 else "")


def _verdict(open_findings, causes) -> str:
    names = {"high": "likely real", "medium": "to review", "low": "low confidence"}
    counts = Counter(finding.best.confidence for finding in open_findings)
    parts = [f"**{counts[level]}** {names[level]}" for level in decisions.CONFIDENCE if counts[level]]
    if not parts:
        return "Nothing found in the code that could be read."
    line = " · ".join(parts)
    if len(causes) < len(open_findings):
        line += f" (from {len(causes)} root cause{'s' * (len(causes) != 1)})"
    return line


def markdown(shown, files, result, open_findings, causes, capabilities, dismissed, settled, concerns=()) -> str:
    """Build the Markdown report from the pieces the scan already worked out."""
    out: list[str] = []
    add = out.append

    add("# MCP evidence scan\n")
    add(f"- **Scanned:** {shown}")
    add(f"- **Date:** {date.today().isoformat()}")
    add(f"- **Python files:** {files}")
    add(f"- **Tools found:** {result.tools}\n")

    add("## Verdict\n")
    add(_verdict(open_findings, causes) + "\n")
    blind_tools, blind_calls = len(result.unknown_tools), len(result.unknown_calls)
    if not result.tools:
        add('> **BLIND:** no tools were found, so nothing was checked. "0 findings" here means "could not see".\n')
    elif blind_tools or blind_calls:
        bits = []
        if blind_tools:
            bits.append(f"{blind_tools} tool registration{'s' * (blind_tools != 1)} not understood")
        if blind_calls:
            bits.append(f"{blind_calls} call{'s' * (blind_calls != 1)} not followed")
        add(f"> **Partly blind:** {', '.join(bits)} — there may be more the scanner cannot see.\n")

    if open_findings:
        add("## Findings\n")
        for findings in causes:
            first, *others = findings
            best = first.best
            add(f"### {first.rule} in {_tools(first)} — {best.confidence}\n")
            add(f"`{first.file}:{first.line}`\n")
            add("```python")
            add(best.code)
            add("```")
            add(f"- **Path:** {' → '.join(best.steps)}")
            add(f"- **Why:** {best.why}\n")
            if others:
                add(f"Same cause, {len(others)} more:")
                for finding in others:
                    add(f"- `{finding.file}:{finding.line}` ({finding.best.confidence}, {_tools(finding)}): "
                        f"`{finding.best.code}`")
                add("")

    if concerns:
        add("## Hidden instructions in descriptions\n")
        add("Text the server shows the model. A description should describe, not command; these do more.\n")
        for concern in concerns:
            add(f"### {concern.rule} in `{concern.tool}` — {concern.confidence}\n")
            add(f"`{concern.file}:{concern.line}`\n")
            add("```")
            add(concern.snippet)
            add("```")
            add(f"- **Why:** {concern.why}\n")

    if capabilities:
        add("## Capabilities (intended access, not bugs)\n")
        for finding in capabilities:
            add(f"- `{finding.file}:{finding.line}` {finding.rule} in {_tools(finding)}: {finding.best.why}")
        add("")

    if dismissed:
        add("## Dismissed by you\n")
        for finding, decision in dismissed:
            add(f"- `{finding.file}:{finding.line}` {finding.rule} ({finding.best.confidence}): "
                f"{decision['verdict']} — {decision['reason']}")
        add("")

    if settled:
        add("## Settled by functions you reviewed\n")
        for (rule, functions), items in settled.items():
            names = " or ".join(f"`{file}:{name}`" for file, name in functions)
            add(f"- {rule}, {len(items)} line{'s' * (len(items) != 1)}, by {names}")
        add("")

    return "\n".join(out) + "\n"

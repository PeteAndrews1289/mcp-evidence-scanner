"""Compare this scanner with bandit on real packages that have published GHSA advisories.

This is the fair test: servers we did not design for, with a known real bug each. Unlike the
corpus, the package sources are not in this repo (they are third-party code), so you supply a
directory of extracted sources and this script scores against it. To populate one:

    mkdir advisory-src && cd advisory-src
    pip download --no-deps --no-binary :all: flyto-core==2.26.7   # ...and the rest below
    # extract each sdist so you have folders named like  flyto-core-2.26.7/

Then, from the repo root (bandit installed):

    python benchmarks/compare_bandit_advisories.py advisory-src

"Caught" (ours) = we report a finding whose rule matches the advisory's class in that package.
"Caught" (bandit) = bandit fired a rule that belongs to that class. bandit has no user-input
path-traversal rule at all, so file-path is structurally out of its reach -- that is the point,
not a trick: a general linter does not model where a tool's input comes from.
"""

import json
import subprocess
import sys
from pathlib import Path

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else "advisory-src")
PY = sys.executable

# (package, vulnerable version, the advisory's vulnerability class)
ADVISORIES = [
    ("flyto-core", "2.26.7", "file-path"), ("gemini-bridge", "1.3.0", "file-path"),
    ("praisonai", "4.6.39", "file-path"), ("wireshark-mcp", "1.1.5", "file-path"),
    ("pptagent", "1.1.35", "file-path"), ("notes-mcp", "0.1.4", "file-path"),
    ("mkdocs-mcp-plugin", "0.4.1", "file-path"), ("kaggle-mcp", "0.1.0", "file-path"),
    ("auto-favicon", "1.0.1", "url-fetch"), ("terminal-controller", "0.1.7", "shell-command"),
    ("kicad-mcp-pro", "4.20.0", "file-path"), ("djust", "1.2.3", "file-path"),
    ("phantom-audio", "1.3.0", "file-path"), ("aws-mcp", "1.7.0", "shell-command"),
    ("mcp-url-downloader", "0.1.0", "url-fetch"), ("mcp-kubernetes-server", "0.1.11", "shell-command"),
    ("excel-mcp-server", "0.1.7", "file-path"), ("mcp-atlassian", "0.21.1", "file-path"),
    ("code-graph-rag", "0.0.246", "file-path"), ("meta-ads-mcp", "1.0.113", "url-fetch"),
]

# bandit rules that belong to each class (bandit has no user-input path-traversal rule at all).
BANDIT_CLASS = {
    "shell-command": {"B602", "B603", "B604", "B605", "B606", "B609"},
    "url-fetch": {"B310"},
    "file-path": set(),
}


def find_dir(name: str, version: str) -> Path | None:
    exact = ROOT / f"{name}-{version}"
    if exact.exists():
        return exact
    for candidate in (*ROOT.glob(f"{name}-{version}"), *ROOT.glob(f"**/{name}-{version}"), *ROOT.glob(f"{name}-*")):
        return candidate
    return None


def ours(path: Path, rule: str) -> tuple[bool, int]:
    reports = [r for r in scan_project(Project.read(path)).reports if r.kind == "vulnerability"]
    return rule in {r.rule for r in reports}, len(reports)


def bandit(path: Path, rule: str) -> tuple[bool, int]:
    args = [PY, "-m", "bandit", "-f", "json", "-q", "-r", str(path)]
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=180)
        ids = [r["test_id"] for r in json.loads(out.stdout or "{}").get("results", [])]
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return False, -1
    return bool(set(ids) & BANDIT_CLASS[rule]), len(ids)


print(f"{'package':<26} {'class':<13} {'ours':<12} {'bandit':<16}")
print("-" * 72)
rows = []
for name, version, rule in ADVISORIES:
    path = find_dir(name, version)
    if not path:
        print(f"{name:<26} {rule:<13} (not downloaded -- see header)")
        continue
    oc, on = ours(path, rule)
    bc, bn = bandit(path, rule)
    rows.append((rule, oc, bc))
    bandit_txt = "timeout" if bn < 0 else f"{'CAUGHT' if bc else 'missed':<7} ({bn} alerts)"
    print(f"{name:<26} {rule:<13} {('CAUGHT' if oc else 'MISSED'):<7}({on:>3})  {bandit_txt}")

print("-" * 72)
n = len(rows) or 1
print(f"RECALL on {len(rows)} advisory packages:  ours {sum(o for _, o, _ in rows)}/{len(rows)}   bandit {sum(b for _, _, b in rows)}/{len(rows)}")
for rule in ("file-path", "url-fetch", "shell-command"):
    sub = [r for r in rows if r[0] == rule]
    if sub:
        print(f"  {rule:<13}: ours {sum(o for _, o, _ in sub)}/{len(sub)}   bandit {sum(b for _, _, b in sub)}/{len(sub)}")

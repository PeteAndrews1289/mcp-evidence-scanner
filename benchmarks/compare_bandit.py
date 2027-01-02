"""Compare this scanner with bandit on the labelled corpus.

bandit is a good, widely-used general-purpose Python security linter. It is not wrong --
it just does not know what an MCP tool is, so on this domain it misses most real bugs and
raises alarms on safe code. This script makes that concrete and reproducible.

For every server in corpus/ we know the truth (vulnerable or safe), from corpus/labels.json.
A good tool catches the vulnerable ones (recall) and stays quiet on the fixed ones (no false
alarms). We count a tool as "flagging" a server if it raises one or more findings on it.

Run from the repo root, with bandit installed (`pip install bandit`):

    python benchmarks/compare_bandit.py
"""

import json
import subprocess
import sys
from pathlib import Path

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project

CORPUS = Path("corpus")
PY = sys.executable
labels = json.loads((CORPUS / "labels.json").read_text(encoding="utf-8"))


def ours(path: Path) -> int:
    """How many vulnerabilities (high/medium/low, but real findings) we report for this server."""
    return sum(r.kind == "vulnerability" for r in scan_project(Project.read(path)).reports)


def bandit(path: Path) -> tuple[int, list[str]]:
    """How many findings bandit raises, and which of its rules fired."""
    args = [PY, "-m", "bandit", "-f", "json", "-q"] + (["-r", str(path)] if path.is_dir() else [str(path)])
    out = subprocess.run(args, capture_output=True, text=True)
    try:
        results = json.loads(out.stdout or "{}").get("results", [])
    except json.JSONDecodeError:
        return 0, []
    return len(results), sorted({r["test_id"] for r in results})


rows = []
for server, vulns in labels.items():
    path = CORPUS / server
    o = ours(path)
    b, ids = bandit(path)
    rows.append((server, "vuln" if vulns else "safe", o, b, ids))

print(f"{'server':<30} {'truth':<5} {'ours':>5} {'bandit':>7}  bandit rules")
print("-" * 78)
for server, truth, o, b, ids in rows:
    print(f"{server:<30} {truth:<5} {o:>5} {b:>7}  {','.join(ids)}")


def rate(truth: str, col: int) -> tuple[int, int]:
    sub = [r for r in rows if r[1] == truth]
    return sum(r[col] > 0 for r in sub), len(sub)


vo, vn = rate("vuln", 2); bo, _ = rate("vuln", 3)
vs, sn = rate("safe", 2); bs, _ = rate("safe", 3)
print("-" * 78)
print(f"RECALL (caught the vulnerable server):   ours {vo}/{vn}   bandit {bo}/{vn}")
print(f"FALSE ALARMS (flagged a fixed server):   ours {vs}/{sn}   bandit {bs}/{sn}")
print(f"TOTAL alerts raised:                     ours {sum(r[2] for r in rows)}   bandit {sum(r[3] for r in rows)}")

"""Score the scanner against servers where we already know the right answer."""

import json
from dataclasses import dataclass
from pathlib import Path

from .project import Project
from .scanner import scan_project


@dataclass
class Score:
    correct: set  # real vulnerabilities we reported
    missed: set  # real vulnerabilities we did not report (false negatives)
    false_alarms: set  # things we reported that are not real (false positives)

    @property
    def precision(self):
        """Of everything we reported, how much was real?"""
        reported = len(self.correct) + len(self.false_alarms)
        return len(self.correct) / reported if reported else None

    @property
    def recall(self):
        """Of everything real, how much did we report?"""
        real = len(self.correct) + len(self.missed)
        return len(self.correct) / real if real else None


def evaluate(corpus: Path) -> Score:
    """Each label names a server: either one file, or a folder of files that belong together."""
    labels = json.loads((corpus / "labels.json").read_text(encoding="utf-8"))
    for path in corpus.rglob("*.py"):
        relative = path.relative_to(corpus)
        if not any(p.as_posix() in labels for p in (relative, *relative.parents)):
            raise ValueError(f"No label for: {relative.as_posix()}")

    expected, reported = set(), set()
    for server, vulnerabilities in labels.items():
        expected |= {(server, v["rule"], v["tool"]) for v in vulnerabilities}
        project = Project.read(corpus / server)
        if project.unreadable or not project.modules:
            raise ValueError(f"Could not read {server}: {project.unreadable}")
        found = scan_project(project).reports
        reported |= {(server, r.rule, r.tool) for r in found if r.kind == "vulnerability"}
    return Score(expected & reported, expected - reported, reported - expected)

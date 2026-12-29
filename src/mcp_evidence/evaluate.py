"""Score the scanner against servers where we already know the right answer."""

import json
import tokenize
from dataclasses import dataclass
from pathlib import Path

from .scanner import scan_source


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


def read_source(path: Path) -> str:
    with tokenize.open(path) as file:  # respects the file's declared encoding
        return file.read()


def evaluate(corpus: Path) -> Score:
    labels = json.loads((corpus / "labels.json").read_text(encoding="utf-8"))
    unlabelled = {p.relative_to(corpus).as_posix() for p in corpus.rglob("*.py")} - labels.keys()
    if unlabelled:
        raise ValueError(f"No label for: {', '.join(sorted(unlabelled))}")

    expected, reported = set(), set()
    for server, vulnerabilities in labels.items():
        expected |= {(server, v["rule"], v["tool"]) for v in vulnerabilities}
        found = scan_source(read_source(corpus / server))
        reported |= {(server, r.rule, r.tool) for r in found if r.kind == "vulnerability"}
    return Score(expected & reported, expected - reported, reported - expected)

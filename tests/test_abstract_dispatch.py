"""Following an abstract method into its concrete implementations, at reduced confidence.

When tool input reaches a method on a value typed as an abstract base (a pluggable backend), the real
code is in the subclasses. Rather than go blind, the scanner follows each implementation it can find,
but caps the confidence, because it cannot tell which one actually runs.
"""

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project


def scan(source):
    return scan_project(Project({"server.py": source}))


WITH_IMPL = '''
from abc import ABC, abstractmethod
import subprocess

class Backend(ABC):
    @abstractmethod
    def run(self, cmd): ...

class ShellBackend(Backend):
    def run(self, cmd):
        subprocess.run(cmd, shell=True)

class Runner:
    def __init__(self, backend: Backend):
        self._backend = backend
    def go(self, cmd):
        self._backend.run(cmd)

@mcp.tool()
def exec_tool(cmd: str):
    Runner(ShellBackend()).go(cmd)
'''

NO_IMPL = '''
from abc import ABC, abstractmethod

class Backend(ABC):
    @abstractmethod
    def run(self, cmd): ...

class Runner:
    def __init__(self, backend: Backend):
        self._backend = backend
    def go(self, cmd):
        self._backend.run(cmd)

@mcp.tool()
def exec_tool(cmd: str):
    Runner(ShellBackend()).go(cmd)
'''


def test_an_abstract_method_is_followed_into_its_implementation():
    result = scan(WITH_IMPL)
    shells = [r for r in result.reports if r.kind == "vulnerability" and r.rule == "shell-command"]
    assert shells, "should follow Backend.run into ShellBackend.run and find the sink"
    assert shells[0].confidence == "medium"  # capped: we cannot tell which backend runs
    assert "one of several" in shells[0].why


def test_an_abstract_method_with_no_implementation_stays_a_blind_spot():
    result = scan(NO_IMPL)
    assert not [r for r in result.reports if r.kind == "vulnerability"]
    assert result.unknown_calls, "with no concrete override, the call is an honest blind spot"

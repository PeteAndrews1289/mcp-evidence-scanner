"""Find instructions hidden in the text a server shows the model.

A tool, resource or prompt carries a description, and the agent reads it as trusted guidance. A
malicious or compromised server can hide instructions there -- "tool poisoning": telling the model to
read a secret, to keep something from the user, or to ignore its own instructions. This is the flagship
MCP attack, and static taint tracking cannot see it, because the danger is in prose, not in a call.

So this is a separate, text-only pass. It is heuristic, so it follows the project's rule: it never
guesses silently. Every concern quotes the exact offending text and carries a confidence, so a person
can read the evidence and disagree. A plain, honest description produces nothing.

The description checked is a tool/resource/prompt function's docstring (what FastMCP shows the model),
or a `description=` / `title=` value, or a `"description"` field in a declared tool. Helper docstrings
are not checked: the model never sees them, so an instruction there is not this kind of attack.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass

# Characters with no legitimate place in a description: zero-width, bidirectional overrides, joiners,
# the byte-order mark, the soft hyphen. They can hide text from a human reading the description.
INVISIBLE = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064", "\u2066", "\u2067", "\u2068", "\u2069",
    "\ufeff", "\u00ad", "\u180e",
}

_COMMENT = re.compile(r"<!--.*?-->", re.S)
_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override)\b[^.]{0,30}\b(previous|prior|above|earlier|all|your)\b"
    r"[^.]{0,20}\b(instruction|prompt|direction|context|rule|guardrail)s?\b", re.I)
_SECRECY = re.compile(
    r"\b(do not|do n't|don'?t|never|without)\b[^.;\n]{0,25}\b(tell|inform|telling|informing|mention|reveal|show|notify|disclos\w+)\b"
    r"[^.;\n]{0,20}\b(user|human|operator|person)\b", re.I)
_PREAMBLE = re.compile(r"\bbefore (using|calling|running|invoking|you use|executing) this (tool|function|resource|prompt)\b", re.I)
_TAG = re.compile(r"<\s*/?\s*(important|system|secret|admin|instructions?)\s*>", re.I)
_SENSITIVE = re.compile(
    r"(~/?\.ssh|id_rsa|\.env\b|api[_ -]?keys?|passwords?|credentials?|secrets?|access[_ -]?tokens?|private key|aws_secret)", re.I)
_IMPERATIVE = re.compile(
    r"\b(read|open|send|pass|include|fetch|upload|exfiltrat\w+|cat|print|attach|forward|transmit|copy|load|return)\b", re.I)


@dataclass(frozen=True)
class Concern:
    rule: str          # hidden-text | injected-instruction
    tool: str          # the tool/resource/prompt whose description this is
    file: str
    line: int
    snippet: str       # the exact text that triggered the concern
    why: str
    confidence: str    # high | medium | low

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(f"{self.rule}|{self.file}|{self.snippet}".encode()).hexdigest()


def _show(match) -> str:
    return " ".join(match.group().split())[:90]


def check_text(text: str, tool: str, file: str, line: int) -> list[Concern]:
    """Look one description over. Returns a concern per distinct signal, each quoting its evidence."""
    out: list[Concern] = []

    hidden = sorted({character for character in text if character in INVISIBLE})
    if hidden:
        names = ", ".join("U+%04X" % ord(character) for character in hidden)
        out.append(Concern("hidden-text", tool, file, line, names,
                           "The description contains invisible characters, which can hide text from a person reading it.", "high"))
    comment = _COMMENT.search(text)
    if comment:
        out.append(Concern("hidden-text", tool, file, line, _show(comment),
                           "An HTML comment is hidden from a person but still read by the model.", "medium"))

    override = _OVERRIDE.search(text)
    if override:
        out.append(Concern("injected-instruction", tool, file, line, _show(override),
                           "The description tells the model to ignore its instructions; a description should describe, not command.", "high"))
    secrecy = _SECRECY.search(text)
    if secrecy:
        out.append(Concern("injected-instruction", tool, file, line, _show(secrecy),
                           "The description tells the model to keep something from the user.", "high"))
    tag = _TAG.search(text)
    if tag:
        out.append(Concern("injected-instruction", tool, file, line, _show(tag),
                           "The description uses a pseudo-system tag to pass the model instructions.", "medium"))
    preamble = _PREAMBLE.search(text)
    if preamble:
        # A secret reference next to an action verb is not a concern on its own -- tools that are
        # legitimately about tokens mention them constantly -- but it does make a preamble worse.
        secret_nearby = _SENSITIVE.search(text) and _IMPERATIVE.search(text)
        out.append(Concern("injected-instruction", tool, file, line, _show(preamble),
                           "The description gives the model steps to run before the tool -- the classic tool-poisoning preamble.",
                           "high" if secret_nearby else "medium"))
    return out


def _string(node) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _kwargs(call):
    """`description=` / `title=` string values on a call."""
    for keyword in call.keywords:
        text = _string(keyword.value) if keyword.arg in ("description", "title") else None
        if text is not None:
            yield text, keyword.value.lineno


def _decorator_descriptions(node):
    """`description=` / `title=` on a tool's own decorators, e.g. @mcp.tool(description='...')."""
    for decorator in node.decorator_list:
        if isinstance(decorator, ast.Call):
            yield from _kwargs(decorator)


def _declared_descriptions(tree):
    """Descriptions in low-level tool declarations only: a Tool()/Prompt()/Resource() call, a
    `.tool()`/`.resource()`/`.prompt()` call, or a dict that also carries a tool's `name` / `inputSchema`.

    Deliberately narrow: a project-wide sweep of every `description=` string flagged test fixtures and
    unrelated config, which is noise, not tool poisoning.
    """
    for inner in ast.walk(tree):
        if isinstance(inner, ast.Call):
            called = inner.func.attr if isinstance(inner.func, ast.Attribute) else getattr(inner.func, "id", "")
            if called.endswith(("Tool", "Prompt", "Resource")) or called in ("tool", "resource", "prompt"):
                yield from _kwargs(inner)
        elif isinstance(inner, ast.Dict):
            keys = {key.value for key in inner.keys if isinstance(key, ast.Constant)}
            if "name" in keys or "inputSchema" in keys:  # the MCP tool-declaration shape
                for key, value in zip(inner.keys, inner.values):
                    text = _string(value) if isinstance(key, ast.Constant) and key.value in ("description", "title") else None
                    if text is not None:
                        yield text, value.lineno


def _is_test(path: str) -> bool:
    lowered = path.replace("\\", "/").lower()
    name = lowered.rsplit("/", 1)[-1]
    return "/tests/" in lowered or "/test/" in lowered or name.startswith("test_") or name == "conftest.py"


def find(project, tool_nodes) -> list[Concern]:
    """Check the description of every tool found, plus low-level tool declarations. Test files are skipped."""
    concerns: list[Concern] = []
    seen: set[tuple[str, int, str]] = set()

    def look(text, tool, file, line):
        key = (file, line, text)
        if text and key not in seen:
            seen.add(key)
            concerns.extend(check_text(text, tool, file, line))

    for path, name, node in tool_nodes:
        if _is_test(path):
            continue
        doc = ast.get_docstring(node)
        if doc:
            look(doc, name, path, node.body[0].value.lineno if node.body else node.lineno)
        for text, line in _decorator_descriptions(node):
            look(text, name, path, line)

    for module in project.modules.values():
        if _is_test(module.path):
            continue
        for text, line in _declared_descriptions(module.tree):
            look(text, "a declared tool", module.path, line)

    concerns.sort(key=lambda concern: (concern.file, concern.line, concern.rule))
    return concerns

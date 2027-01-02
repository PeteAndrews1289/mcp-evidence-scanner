# How this scanner compares with bandit

[bandit](https://github.com/PyCQA/bandit) is the standard, widely-used Python security
linter. It is a fine tool — but it is *general-purpose*: it matches risky code patterns and
has no model of where a value came from. An MCP scanner's whole job is the opposite: follow a
**tool's input** (which an attacker may influence) to a dangerous call. So on MCP servers the
two behave very differently, and that difference is worth measuring rather than asserting.

Two tests: one reproducible here, one on real-world code we did not design for.

## Test 1 — the labelled corpus (reproducible)

`corpus/` holds 15 matched pairs: a `vulnerable.py` with one planted bug and a `fixed.py` that
guards it. We know the truth for each, so we can measure both recall (caught the bug) and false
alarms (flagged safe code). A tool "flags" a server if it raises one or more findings on it.

```
python benchmarks/compare_bandit.py
```

|                                   | this scanner | bandit |
|-----------------------------------|:------------:|:------:|
| **Recall** (caught the vulnerable server) | **15 / 15** | 3 / 15 |
| **False alarms** (flagged a fixed server) | **0 / 15**  | 2 / 15 |

bandit catches the two plain `subprocess(..., shell=True)` cases and the one string-built SQL
query (its `B608` rule), and flags two of the *fixed* servers as well (it sees the same
`subprocess` call whether or not the input is now confined — it cannot tell). It reports nothing
on any file-path or url-fetch bug, because it has no user-input path-traversal or SSRF rule.

## Test 2 — real GHSA advisories (the fair test)

The corpus is ours, so the honest test is code we never saw: 20 published packages, each with a
real advisory and a known vulnerability class. Package sources are third-party, so they are not
committed; `benchmarks/compare_bandit_advisories.py` scores against a directory you populate
(its header shows how).

| Recall on 20 advisory packages | this scanner | bandit |
|--------------------------------|:------------:|:------:|
| **Overall**                    | **19 / 20**  | 3 / 20 |
| file-path (14)                 | **14 / 14**  | 0 / 14 |
| url-fetch (3)                  | **3 / 3**    | 0 / 3  |
| shell-command (3)              | 2 / 3        | 3 / 3  |

bandit's only hits are shell-command cases — the patterns it is built for — and even there it
drags along large volumes of off-target noise on these real codebases (one package produced
over ten thousand alerts). It scores zero on every file-path and url-fetch advisory.

### The one we "miss" — and why it's honest, not a gap

`aws-mcp` (shell-command class) is our single miss. Its tool input reaches
`subprocess.run(list(cmd))` — the **list** form, with no shell. That is *not* shell-command
injection: the OS never starts a shell, so `;` and `&&` in the input are inert. We deliberately
do **not** flag list-form exec as a shell bug (see the corpus and `sinks.py`), so we report it as
a blind spot rather than a false "caught." bandit's rule fires on any `subprocess.run`, shell or
not, which is why it "catches" this one — and also why it raises the false alarms in Test 1.

## Why the gap exists

It isn't that one tool is better code. It's domain fit:

- **bandit** answers *"does this line look like a dangerous API call?"* Good for "never use
  `shell=True`", blind to "this path came from a tool parameter and is never confined."
- **this scanner** answers *"can a tool's input reach a dangerous call unchecked?"* — which is
  exactly the MCP threat model, and why it finds the file-path and SSRF bugs bandit cannot see,
  while staying quiet on guarded code.

# MCP evidence scanner

Finds places in Python MCP servers where tool input reaches a shell, a file path, a URL, code execution, or a SQL query unsafely.
It also reads the descriptions the server shows the model and flags instructions hidden there.
It shows the evidence for every finding and measures its own accuracy.

It reads code without running it, and the scanner itself has no dependencies.

## Why

MCP scanners already exist, but [a 2026 study](https://arxiv.org/abs/2607.11086) found that fewer than
half of the alerts it sampled were real. This project aims for fewer findings that you can check yourself:

- **Evidence:** each finding shows the line, the path the input took to get there, and why it matters.
- **Capabilities are not vulnerabilities:** "this tool runs programs" is listed separately from "this tool can be attacked".
- **A published score:** the scanner is tested on servers whose vulnerabilities are proven by working attacks.

## Setup

In PowerShell, from this folder. On Windows, keep the project somewhere with a short path, such as
`C:\code\mcp-evidence-scanner`, because pip can fail on very long paths.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Use

```powershell
.\.venv\Scripts\mcp-evidence.exe scan path\to\server
.\.venv\Scripts\mcp-evidence.exe scan owner/name                     # clone a GitHub repo, scan it, delete it
.\.venv\Scripts\mcp-evidence.exe scan https://github.com/owner/name
.\.venv\Scripts\mcp-evidence.exe scan path\to\server --decisions my-decisions.jsonl
.\.venv\Scripts\mcp-evidence.exe scan owner/name --report scan.md        # also save the findings as Markdown
.\.venv\Scripts\mcp-evidence.exe scan owner/name --sarif scan.sarif      # also save SARIF, for GitHub code scanning / CI
.\.venv\Scripts\mcp-evidence.exe survey owner/one owner/two path\to\three # scan many, ranked worst-first
.\.venv\Scripts\mcp-evidence.exe survey --from targets.txt --out results\  # a report and SARIF per server
.\.venv\Scripts\mcp-evidence.exe discover --out targets.txt               # find newly published servers to scan
.\.venv\Scripts\mcp-evidence.exe evaluate corpus
.\.venv\Scripts\python.exe -m pytest
```

`scan` leads with a headline: what was scanned, how many tools were found, a one-line verdict, and a `Partly blind`
or `BLIND` line whenever anything was out of sight. Given a GitHub `owner/name` or a git URL, it shallow-clones the
repo to a temporary folder, scans it and deletes it; the clone is only ever read (parsed with `ast`), never run.
With `--report FILE` it also writes the same findings as a Markdown file you can keep or share. With `--sarif FILE`
it writes SARIF 2.1.0, which GitHub code scanning, editors and CI gates read: confidence becomes a level, a finding
you dismissed or a review settled is a *suppressed* result, and the blind spots ride along as execution notifications.

`scan` exits with 0 if it finds nothing and noticed no blind spots, 1 if it finds vulnerabilities, 2 if a file
could not be scanned, and 3 if it found nothing but could not see everything.

### Surveying many servers

`survey` scans a list of servers — folders, git URLs or `owner/name`, given as arguments or with `--from FILE`
(one per line) — and prints a **worst-first leaderboard**: risk, tools found, taint findings by confidence
(high/medium/low), hidden-instruction concerns (high in parentheses), and how much was out of sight. The aim is
to turn a field of repositories into the few worth reading yourself. A server the scanner is mostly blind to is
ranked as `blind`, never quietly as `clean`. One repository that cannot be cloned or read is shown as `error` and
does not stop the rest. With `--out DIR` it writes a full report and SARIF for each server (named after it) plus a
`leaderboard.md`. It exits 1 if any server has a high-confidence finding. Scanning is static — no server's code is
ever run — so pointing it at strangers' repositories is safe; the clones are shallow and read only.

### Finding servers to scan

`discover` asks two public, first-party APIs what has just been published — GitHub's repository search (Python
repos that look like MCP servers, newest first) and PyPI's newest-packages feed (names or summaries that mention
MCP, each resolved to its GitHub repository) — and prints a deduplicated list of `owner/name`. With `--out FILE`
it writes them one per line, ready for `survey --from FILE`, so the two together are a watchtower over new servers:

```powershell
$env:GITHUB_TOKEN = (gh auth token)   # optional, but GitHub search is rate-limited without it
.\.venv\Scripts\mcp-evidence.exe discover --out targets.txt
.\.venv\Scripts\mcp-evidence.exe survey --from targets.txt --out results\
```

`--source github|pypi|both`, `--query` (the GitHub search), and `--limit` tune it. It only asks what exists; it
runs no code, and it sends no identifying information — the request carries a plain agent string, never your name
or email.

### In CI

`.github/workflows/scan.yml` runs the scanner and keeps its SARIF two ways: as a downloadable build artifact
(`scan-sarif`, on any repository), and as code-scanning alerts in the Security tab (which needs a public repo or
GitHub Advanced Security — on a private repo without it the upload is skipped, so use the artifact). On a push it
scans [`examples/`](examples) — one deliberately vulnerable demo server — so the Security tab shows a clean set of
intentional findings; run it by hand (Actions → scan → Run workflow) with a folder, git URL,
or `owner/name` to scan any MCP server. The workflow binds that input through an environment variable rather than
into the shell, so the target cannot inject a command. To turn it into a gate, drop the `continue-on-error` on the
scan step so a run with findings fails the job.

| Confidence | What it means |
|---|---|
| High | Input reaches the dangerous call, and no check was seen |
| Medium | There is a check, but the scanner cannot tell whether it works |
| Low | Probably not a problem, for the reason given. For example, input chooses the value but does not seem to be part of it |

### Findings that share a cause

If a dangerous value is put together in one place and then used on 40 lines, you get one explanation followed by the other
39 lines. Every line is still shown and counted, with its own confidence. "Separate causes" in the summary is the number of groups.

Treat a group as a place to start, not a verdict. Fix the cause, then scan again. `decide` still covers one line at a time,
because a reason that is right for one line can be wrong for the next.

### Remembering what you decided

```powershell
.\.venv\Scripts\mcp-evidence.exe decide path\to\server server.py:12 --verdict false-alarm --reason "Names come from a fixed list" --decisions my-decisions.jsonl
```

The verdict is `false-alarm`, `intended` (the tool is meant to have this access) or `real`. The first two stop the finding
from counting, but it is still listed with your reason.

- **A decision ends when the code changes.** If any file the input passed through is edited, or another tool reaches the
  same line, the finding comes back with your earlier reason next to it.
- **The log only grows.** Changing your mind adds a line, so you can always see what was decided and why.
- **You have to name the file every time.** If the scanner looked for one by itself, a server could ship a file that
  dismisses its own vulnerabilities. Keep the log outside the server's folder, with one log per server.

### Reviewing a checking function

Sometimes many findings depend on one function that the scanner cannot judge. Read it once and record what you concluded:

```powershell
.\.venv\Scripts\mcp-evidence.exe review path\to\server utils.py:check_path --input path --makes-safe return --rule file-path --verdict works --reason "The folder is always set" --decisions my-decisions.jsonl
```

- **`--makes-safe`** says what can be trusted: `return` for the value it gives back, or `input` if it raises an error on bad input.
- **Settled is not hidden.** Every line it settles is still listed, under your reason, but no longer counts.
- **It only covers calls like the one you judged.** If the code passes anything besides `--input`, or changes the value afterwards, the finding stays.
- **A changed function is a new function.** The review ends if its file, or any project file it imports, changes. A method can depend on code
  anywhere, so its review ends when anything in the project changes.
- `--verdict broken` records that a check can be bypassed. The latest review counts, and a line you called `real` stays.
- **For a URL, it covers only the first address.** If the call also follows redirects, the finding stays and moves up to high confidence: any site
  will do, so an attacker can use their own to redirect past the check.

In one real package, `flyto-core` 2.26.7, a single review settled 40 of 104 findings. In 2.26.8 the file had changed, so all of them came back.

## Current score

| | Our own servers | Real servers it had never seen |
|---|---|---|
| Recall (how many known bugs were found) | 15 of 15 | 5 of 10, and one more partly |
| Precision (how many findings were real) | 15 of 15 | 11 of 59 real mistakes |
| Precision, high confidence only | Not measured | 5 of 32 real mistakes |

The scanner was frozen before we looked at the real servers, and **it did not pass** the marks we had set beforehand. Of the 59 findings, 13 are access
the tool is *meant* to have, 13 are under review and 22 are false alarms. It has improved since, but those servers helped to improve it, so
the score stays as it was. See [the second fresh test](docs/SECOND_FRESH_TEST.md) for the details, and [the first one](docs/FRESH_TEST.md) and
[the first real-world test](docs/REAL_WORLD_TEST.md) for how it got there.

**Do not rely on this scanner yet.** It fully found only half of the known bugs, and most of what it reports is not a real mistake. It lists what it could
not follow, so read that part of the output before trusting a result of zero.

## Compared with bandit

Against [bandit](https://github.com/PyCQA/bandit), the standard general-purpose Python linter: on the corpus this scanner
caught 15 of 15 bugs with no false alarms, bandit 3 of 15 with 2 false alarms; on 20 real published advisories it caught
19, bandit 3. bandit is not built for this — it matches risky patterns but has no model of where a tool's input comes from,
so it cannot see a path-traversal or SSRF bug at all. The method, the reproducible script, and the one case we honestly
miss are in [benchmarks/COMPARISON.md](benchmarks/COMPARISON.md).

## The corpus

Each folder holds a vulnerable server and a fixed one. `tests/test_corpus.py` attacks both through a real
MCP client: the attack must work on the first and fail on the second.

**The vulnerable servers really are exploitable. Do not connect them to an MCP client you use.**

| Case | Bug | Found? |
|---|---|---|
| `01_shell_command` | Input is pasted into a shell command | Yes |
| `02_file_path` | Input can escape the intended folder | Yes |
| `03_url_fetch` | Input can point at internal services | Yes |
| `04_shell_via_helper` | Same as 01, but inside a helper function | Yes |
| `05_check_in_helper` | A helper notices a bad path but does not stop the tool | Yes |
| `06_other_file` | Same as 02, but the file is opened by code in another file | Yes |
| `07_class_method` | Same as 02, but the file is opened by a method of an object | Yes |
| `08_returned_check` | A helper returns a checked path, but one way out skips the check | Yes |
| `09_shared_handler` | Same as 02, but one handler runs every tool by looking it up in a table | Yes |
| `10_sibling_folder` | The check also accepts a folder whose name starts the same way | Yes |
| `11_open_list` | Input must be on a list, but the caller can add to the list | Yes |
| `12_stored_function` | An object is handed a function that does not check the path | Yes |
| `13_redirect` | The address is checked, but a redirect leads somewhere else | Yes |
| `14_code_exec` | Input is deserialized with an unsafe YAML loader, which runs code | Yes |
| `15_sql_injection` | Input is built into a SQL query instead of a bound parameter | Yes |

## Known limits

- **False alarms when a helper has an unchecked way out.** `path = checked_path(name)` is trusted only if every path
  the helper can return was checked. If one exit skips the check, it is reported with medium confidence, even when
  that exit can never happen in practice.
- **Input that only picks something** gets low confidence. This is a judgement and can be wrong, so these findings are
  shown and not hidden. The scanner does not check who can add to the list. The same goes for input that comes after
  a host chosen elsewhere, as in `f"{BASE_URL}/notes/{name}"`.
- A function stored in an object is followed only if every place that could set it agrees on the same one.
- **Grouping by cause is a judgement too.** Lines are grouped by where their value was put together. One group can still need
  several fixes, and one mistake can be split over several groups. The group names the place, so you can check it.
- **It only knows the dangerous calls listed in `sinks.py`.** Others that receive tool input are listed as blind spots.
- A decision about a line is not reopened by a change in a file that the input never passed through, such as a settings file.
- Neither decisions nor reviews notice a change in an installed package or in the settings of the computer it runs on.
- A function that answers yes or no, has a decorator or uses `yield` cannot be covered by a review.
- Input is followed into functions and class methods, including in other files. A method is only followed when the
  code gives a clear clue about the object's class. Otherwise the call is listed as a blind spot, including when the input is inside the
  object, as in `make(path).save()`.
- If a call like `x.get()` could be a dictionary or one of the project's own classes, the scanner assumes the dictionary. It prints how many times it did
  that, but this does not count as a blind spot, so it does not change the exit code.
- Tools are found through `@server.tool()`, `server.tool()(function)`, `add_tool()`, the SDK's low-level `Server`, and a project's
  own `register_tool()`. For a project that answers MCP messages without the SDK, it makes a best guess. If it cannot tell which function is being registered, or a function marked as registered is never reached, it lists a blind spot.
- **Resources and prompts are checked too,** the same way as tools: a resource's parameters are filled from its URI
  template (`@server.resource("note://{name}")`), a prompt's from the client (`@server.prompt()`), and the low-level
  `read_resource` / `get_prompt` handlers receive the request directly. All of them carry client-controlled input.
- It understands helpers that answer yes or no only when the answer comes from a check it knows. Others, such as
  matching an ID against a pattern, get medium confidence.
- The list of blind spots is not complete either. Calls assumed to be harmless are left out, and some code, such
  as a function that uses variables from the function around it, is not tracked closely.
- When input goes into one field of an object, the others are reported with low confidence, but only if nothing except
  the class's own `__init__` sets them. In every other case, and for dataclasses, all fields are treated as input. This causes false alarms.
- It cannot tell a tool that is *meant* to open any file from one that does so by mistake.
- It misses input smuggled in as a command-line option (such as `--output=file`) when no shell is involved.
- It understands two kinds of safety check. One is a folder check after `resolve()` or `os.path.realpath()`, written with
  `is_relative_to()`, `relative_to()`, `startswith(folder + os.sep)`, `os.path.commonpath()` or `.parents`. The other
  is a host allowlist on the same parsed URL that is fetched. Other checks that can stop the tool lower the
  confidence to medium.
- For a checked URL, it knows whether `requests`, `httpx`, `aiohttp` and `urllib` follow redirects. It does not know whether an allowed site really has a redirect
  that an attacker can use, so that gets medium confidence. It cannot judge code that checks each redirect with a hook, and it loses sight of a web client that
  is created in one function and used in another. It does not look for a site that changes its address between the check and the request (*DNS rebinding*).

### Hidden instructions in descriptions

A tool, resource or prompt carries a description, and the agent reads it as trusted guidance. A malicious
or compromised server can hide instructions there — telling the model to read a secret, to keep something
from the user, or to ignore its own instructions. This is "tool poisoning", and taint tracking cannot see
it, because the danger is in prose, not in a call. So a separate text-only pass reads each description (a
tool's docstring, a `description=` / `title=` value, or a `"description"` field) and flags:

- **hidden-text** — invisible or bidirectional characters, or an HTML comment, that hide text from a person.
- **injected-instruction** — "ignore previous instructions", a secrecy directive ("do not tell the user"),
  a `<system>`-style tag, or the "before using this tool…" preamble.

A reference to secrets (`~/.ssh`, `.env`, an API key) is deliberately *not* a concern on its own: tools that
are legitimately about tokens mention them constantly, and flagging that was pure noise on real servers. A
secret reference only raises the confidence of a preamble that already looks like an instruction.

This check is heuristic, so it follows the same rule as the rest: it never fires silently. Every concern
**quotes the exact text** and carries a confidence, so you can read the evidence and disagree. A plain,
honest description produces nothing. A high-confidence concern fails the exit code like a vulnerability;
medium and low are reported but do not. Helper docstrings are not checked — the model never sees them.

New to the project? Start with [docs/GUIDE.md](docs/GUIDE.md).

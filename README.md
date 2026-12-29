# MCP evidence scanner

Finds places in Python MCP servers where tool input reaches a shell, a file path or a URL unsafely.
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
.\.venv\Scripts\mcp-evidence.exe evaluate corpus
.\.venv\Scripts\python.exe -m pytest
```

`scan` exits with 0 if it finds nothing and noticed no blind spots, 1 if it finds vulnerabilities, 2 if a file
could not be scanned, and 3 if it found nothing but could not see everything.

## Current score

| | Our own servers | Real servers |
|---|---|---|
| Precision (how many findings were real) | 9 of 9 | 20 of 56, with 2 more under review |
| Recall (how many real bugs were found) | 9 of 9 | 4 of 5 |

14 of the 20 real findings are access the tool is *meant* to have, such as a file manager opening any file.
Only 6 are mistakes. The real servers were also used to decide what to improve, so they flatter the scanner.

**Do not rely on this scanner yet.** It works on the small servers written alongside it, but on real ones most of
what it reports is a false alarm, and it has not been tried on servers we did not tune it on. It lists what it could not follow, so read
that part of the output before trusting a result of zero. See [the real-world test](docs/REAL_WORLD_TEST.md) for what happened and why.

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

## Known limits

- **False alarms when a helper has an unchecked way out.** `path = checked_path(name)` is trusted only if every path
  the helper can return was checked. If one exit skips the check, it is reported with medium confidence, even when
  that exit can never happen in practice. This causes most of the false alarms on real servers.
- Input is followed into functions and class methods, including in other files. A method is only followed when the
  code gives a clear clue about the object's class. Otherwise the call is listed as a blind spot.
- Tools are found through `@server.tool()`, `server.tool()(function)`, `add_tool()`, and the SDK's low-level `Server`.
  If it cannot tell which function is being registered, it lists a blind spot. Resources and prompts can take input
  too, but are not checked or listed.
- It does not understand helpers that answer yes or no, such as `if not is_valid(paper_id): return`. These findings
  get medium confidence.
- The list of blind spots is not complete either. Calls assumed to be harmless are left out, and some code, such
  as functions defined inside other functions, is not tracked closely.
- It cannot tell a tool that is *meant* to open any file from one that does so by mistake.
- It misses input smuggled in as a command-line option (such as `--output=file`) when no shell is involved.
- It understands two safety checks: `resolve()` followed by `is_relative_to()` or `relative_to()`, and a host allowlist on the
  same parsed URL that is fetched. Other checks that can stop the tool lower the confidence to medium.
- It does not check whether an allowed host can redirect somewhere else.

New to the project? Start with [docs/GUIDE.md](docs/GUIDE.md).

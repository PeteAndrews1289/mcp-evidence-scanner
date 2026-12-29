# Real-world test

The first run on MCP servers the scanner has never seen. Predictions are written down before any results.

## Predictions (2026-12-29)

**Which will drop more, precision or recall?**

- **peteandrews1289: precision.** Fewer than half of the alerts sampled from other MCP scanners were real.
- **Claude: recall.** The scanner says nothing about code it cannot follow, such as methods, other files and
  servers built on the low-level `Server`. Real projects use all three.

## Servers

Chosen on 2026-12-29 from published advisories, project activity and size, before scanning any of them.
The code is only read, never installed or run.

### Part A: precision

Current releases of maintained servers. Every finding is checked by hand.

| Package | Version |
|---|---|
| `mcp-server-fetch` | 2026.12.25 |
| `arxiv-mcp-server` | 0.8.3 |
| `duckduckgo-mcp-server` | 0.8.0 |
| `jupyter-mcp-server` | 2.3.9 |
| `windows-mcp` | 0.9.1 |

### Part B: recall

Each has a published bug of a type the scanner is meant to catch. We scan the version with the bug and a later one.

| Package | Bug | With the bug | Later | Advisory |
|---|---|---|---|---|
| `mcp-kubernetes-server` | shell-command | 0.1.11 | 0.1.12 (fix not confirmed) | [GHSA-4hqq-7q79-932p](https://github.com/advisories/GHSA-4hqq-7q79-932p) |
| `excel-mcp-server` | file-path | 0.1.7 | 0.1.8 | [GHSA-j98m-w3xp-9f56](https://github.com/advisories/GHSA-j98m-w3xp-9f56) |
| `mcp-atlassian` | file-path | 0.21.1 | 0.22.0 | [GHSA-g5r6-gv6m-f5jv](https://github.com/advisories/GHSA-g5r6-gv6m-f5jv) |
| `code-graph-rag` | file-path | 0.0.246 | 0.0.345 | [GHSA-vvr2-h2jp-838m](https://github.com/advisories/GHSA-vvr2-h2jp-838m) |
| `meta-ads-mcp` | url-fetch | 1.0.113 | 1.0.115 | [GHSA-45gf-fjxp-cjpq](https://github.com/advisories/GHSA-45gf-fjxp-cjpq) |

`mcp-server-git` was left out of the recall score. Its published bug is input smuggled in as a git option, which
the README already lists as something the scanner does not detect.

## First run

Run on 2026-12-29 with the scanner as of commit `b01c070`.

| | Our own servers | Real servers |
|---|---|---|
| Recall | 5 of 5 | **0 of 5** known bugs found |
| Precision | 5 of 5 | **0 of 6** findings were real, with 1 more under review |

### Part A: no findings at all

That is not a clean bill of health. The scanner could barely see into these servers: across all five it
recognised one dangerous call. `arxiv-mcp-server` uses the low-level `Server`, so it saw no tools there at all.
With no findings, part A cannot give a precision figure. The one above comes from the servers in part B.

### Part B: why each known bug was missed

| Package | What hid the bug |
|---|---|
| `mcp-kubernetes-server` | Tools registered with `mcp.tool()(function)`, then a class method in another file |
| `excel-mcp-server` | Files opened with `load_workbook()`, which the scanner does not know, mostly in other files |
| `mcp-atlassian` | A class method in another file |
| `code-graph-rag` | Low-level `Server`, and a class method in another file |
| `meta-ads-mcp` | A function in another file |

All five involve code in another file. `mcp-kubernetes-server` 0.1.12 does fix its bug: it no longer uses a shell.

### The false alarms

- `mcp-atlassian` 0.22.0, two findings on one line: the path is checked properly, by a helper in another file
  that returns the checked path. The scanner gave these medium confidence.
- `meta-ads-mcp`, four findings on one line: the host comes from a setting with a fixed default, not from the
  input. The scanner did not recognise that, and gave these high confidence.

### Conclusions

Both predictions were partly right. Recall fell further, from 5 of 5 to 0 of 5, but precision collapsed too.

The worst problem is that the scanner printed "Vulnerabilities: 0" for servers it could not see into. It should say
what it could not follow. After that, the biggest gain is following input into other files.

## Second run

Run on 2026-12-29, the same day, on the same servers. Two changes: the scanner reports what it could not see, and
it follows input into functions in other files. While checking the results we also fixed a false alarm about
addresses built from constants, and made it report each line of code once however many tools reach it.

| | First run | Second run |
|---|---|---|
| Known bugs found (part B) | 0 of 5 | **1 of 5** (`meta-ads-mcp`) |
| Findings in part A that were real | no findings | **0 of 10**, with 1 more under review |
| Scans that admit they are incomplete | 0 of 15 | **15 of 15** |

**These servers are no longer a fair test.** We used them to decide what to fix. The next honest score needs servers
we have not looked at.

### What still hides the other four bugs

| Package | What the scanner now says |
|---|---|
| `mcp-kubernetes-server` | No tools found, and 39 registrations not understood |
| `code-graph-rag` | No tools found, and 1 low-level handler not understood |
| `excel-mcp-server` | 117 calls not followed, including `load_workbook()` |
| `mcp-atlassian` | 108 calls not followed, including the class methods that lead to the bug |

### New false alarms

- `windows-mcp`, ten lines: input does reach any file on the computer, but that is what the tool is for, and its
  description says so. The scanner cannot tell intended access from a mistake.
- `meta-ads-mcp` 1.0.115, three lines: the bug is fixed there, but by a check on the web address that the scanner does
  not understand. It gives medium confidence both before and after the fix, so it cannot tell the two apart.

## Third run

Run on 2026-12-29, on the same servers. One change: input is followed into class methods.

| | First run | Second run | Third run |
|---|---|---|---|
| Known bugs found (part B) | 0 of 5 | 1 of 5 | **2 of 5** (adds `mcp-atlassian`) |

It found the `mcp-atlassian` bug by working out that `confluence_fetcher` is a `ConfluenceFetcher`, then following the
path through two of its methods to the `open()` call.

### Every finding, judged by hand

Findings are counted once per line of code, across all 15 packages. We judged them by reading the code, not by
attacking the servers.

| Verdict | Lines | Where |
|---|---|---|
| Real mistake | 4 | The known bugs in `mcp-atlassian` 0.21.1 (1) and `meta-ads-mcp` 1.0.113 (3) |
| Real access, but intended | 10 | `windows-mcp`, whose tools are meant to reach any file |
| False alarm | 26 | `jupyter-mcp-server` (17), `duckduckgo-mcp-server` (2), and the fixed versions and false alarms from before (7) |
| Under review | 2 | |

The second run called the `windows-mcp` lines false alarms. That was wrong. The risk is real, so they now have their
own row. The scanner itself still cannot tell them apart from mistakes.

### Why there are so many new false alarms

- **A helper returns the checked path (16 lines).** `jupyter-mcp-server` does
  `path = absolutize_under_root(app, path)`, which refuses any path outside its folder. The scanner does not
  understand checks that are returned, and gave most of these high confidence. `mcp-atlassian` 0.22.0 has the same
  problem in 2 lines.
- **A check the scanner does not understand (2 lines).** `duckduckgo-mcp-server` checks the address before every
  request, including redirects.
- **The wrong part of the address (1 line).** Input was in the path of the address, but the host came from settings.

### What this tells us

Following methods found one more known bug and added 18 false alarms in popular servers. Understanding returned checks
would remove most of them, so that matters more now than finding extra ways to reach code.

`mcp-kubernetes-server` and `code-graph-rag` are still hidden by how they register tools, and `excel-mcp-server` by
`load_workbook()`, which the scanner does not know opens a file.

## Fourth run

Run on 2026-12-29, on the same servers. One change: the scanner understands helpers that check a value and return it.

| | Third run | Fourth run |
|---|---|---|
| Known bugs found | 2 of 5 | 2 of 5 |
| False alarms | 26 | **24** |
| False alarms given high confidence | 14 | **2** |

### We expected more

After the third run we said this would remove most of the new false alarms, 18 lines in all. It removed 2, both in
`mcp-atlassian` 0.22.0. The other 16 are in `jupyter-mcp-server`, whose helper starts like this:

```python
if serverapp is None or getattr(serverapp, "root_dir", None) is None:
    return notebook_path
```

With no root folder set, the path comes back unchecked. We believe that does not happen in normal use, so we still
count these as false alarms. But the scanner cannot know that from the code. It now reports them with medium
confidence and points to the check. Trusting any helper that contains a check would have removed all 18, and would
also have missed the bug in pair 08.

### A bug in the scanner

While testing this we found that the scanner accepted a check against a folder or host list chosen by the caller. An
attacker who picks the folder can pass that check, so it proves nothing. This is fixed, and has tests.

## Fifth run

Run on 2026-12-29, on the same servers. The scanner now recognises the other ways of registering tools, and
understands `path.relative_to(folder)` as a check.

| | Fourth run | Fifth run |
|---|---|---|
| Known bugs found | 2 of 5 | **4 of 5** (adds `mcp-kubernetes-server` and `code-graph-rag`) |
| Packages where no tools were found | 5 of 15 | **0 of 15** |
| False alarms | 24 | 36 |
| False alarms given high confidence | 2 | 2 |

For both new bugs, the scanner reports the vulnerable version and stays quiet about the same code in the fixed one.

| Verdict | Lines | What changed |
|---|---|---|
| Real mistake | 6 | Adds the two new bugs |
| Real access, but intended | 14 | Adds `mcp-kubernetes-server`'s copy tool, 2 lines in each version |
| False alarm | 36 | Adds 12 in `arxiv-mcp-server` |
| Under review | 2 | |

The `arxiv-mcp-server` lines all use a paper ID that must match a strict pattern first. The check is in a helper that
answers yes or no, `is_valid_arxiv_id(paper_id)`, which the scanner does not understand. All 12 have medium
confidence.

The last known bug is in `excel-mcp-server`. The scanner does not know that `load_workbook()` opens a file.

**4 of 5 is not a fair recall score.** We read these five bugs, then built what was needed to find them. The next score
has to come from servers we have not looked at.

## Later: the last known bug

The scanner now knows `load_workbook()`, so it reports the bug in `excel-mcp-server` 0.1.7: **5 of 5**. As above, this is
not a fair score, because these five bugs are what we built it to find.

It reports 41 lines there, but they have one cause: a single function that chooses the path. It now lists them as one group
and names that function. It reports the same 41 lines in the
fixed version. That version checks the path when the server runs over the network, but still allows any path when it runs
locally. So one way out really is unchecked, and a person has to decide whether that is acceptable.

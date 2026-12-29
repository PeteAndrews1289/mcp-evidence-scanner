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

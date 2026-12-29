# Second fresh test

The [first fresh test](FRESH_TEST.md) was used to improve the scanner, so better scores on those servers prove little. This
test uses servers it has never scanned, and says in advance what counts as good enough.

**Status: planned.** The predictions are in. Nothing has been downloaded or scanned.

## Rules

1. The list, the pass marks, the predictions and the scanner are fixed before we look at any results.
2. The scanner is frozen at commit `544b822`. Fixes come after the score is written down, and do not change it.
3. Code is only read. Nothing is installed or run.
4. Every finding is judged by hand, as a mistake, intended access, or a false alarm. The reason is logged.
5. Possible new bugs are kept out of this file until the maintainers have been told.

## Pass marks

Agreed on 2026-12-29, before anything was downloaded.

| Question | Pass | Fail or unknown |
|---|---|---|
| Does it find known bugs? | At least 8 of 10 | Fewer |
| Can high confidence be trusted? | At least half of the high-confidence lines are real mistakes | Under half. With fewer than 5 such lines, the answer is "still unknown", not a pass |
| Does it notice when a bug is fixed? | At least 3 of 4 fixed versions no longer report that bug | Fewer |

Lines under review and intended access do not count as real mistakes. For a known bug to count as found, the scanner has to report
the dangerous call the advisory is about, and not just any line in the same server. A partly found bug is reported as partly
found and does not count towards the 8.

## How the servers were chosen

Chosen on 2026-12-29, without looking at any of their files. We did read the start of each advisory, and some name the function
with the bug or quote a few lines of it.

**Popular:** the next five on the [top PyPI packages list](https://hugovk.github.io/top-pypi-packages/) of 2026-12-01, with the same
rules as before.

**Known bugs:** the ten newest in GitHub's reviewed advisories for Python that fit: a server we have not used, a bug that a
tool's input can reach, and one of the three kinds the scanner claims to find.

## Part A: popular servers

| Package | Version | Size | Downloads |
|---|---|---|---|
| `awslabs-aws-documentation-mcp-server` | 1.2.8 | 45 KB | 372,571 |
| `chroma-mcp` | 0.2.6 | 14 KB | 363,272 |
| `awslabs-aws-api-mcp-server` | 1.6.4 | 211 KB | 343,648 |
| `mcp-clickhouse` | 0.10.0 | 75 KB | 324,366 |
| `workspace-mcp` | 2.12.0 | 623 KB | 312,782 |

Skipped: `mcp-grafana` and `mcp-server-appwrite` do not ship as plain Python, `mcp-proxy` is a proxy, `databricks-mcp`,
`django-mcp-server` and `fastmcp-extensions` are libraries, and `mcp-server-git` was already discussed in the first test.

## Part B: servers with a published bug

| Package | Kind | Vulnerable | Fixed | Size | Advisory |
|---|---|---|---|---|---|
| `flyto-core` | file-path | 2.26.7 | 2.26.8 | 1.8 MB each | [GHSA-p34x-fmph-9fjx](https://github.com/advisories/GHSA-p34x-fmph-9fjx) |
| `gemini-bridge` | file-path | 1.3.0 | 1.3.1 | 12 KB each | [GHSA-c5px-58j2-7fqp](https://github.com/advisories/GHSA-c5px-58j2-7fqp) |
| `praisonai` | file-path | 4.6.39 | 4.6.40 | 2.2 MB each | [GHSA-9cr9-25q5-8prj](https://github.com/advisories/GHSA-9cr9-25q5-8prj) |
| `wireshark-mcp` | file-path | 1.1.5 | none listed | 82 KB | [GHSA-3r68-x3xc-rxpg](https://github.com/advisories/GHSA-3r68-x3xc-rxpg) |
| `pptagent` | file-path | 1.1.35 | 1.1.36 | 4.6 MB each | [GHSA-pxhg-7xr2-w7xg](https://github.com/advisories/GHSA-pxhg-7xr2-w7xg) |
| `notes-mcp` | file-path | 0.1.4 | none | 3 KB | [GHSA-vc5j-42hh-j3mr](https://github.com/advisories/GHSA-vc5j-42hh-j3mr) |
| `mkdocs-mcp-plugin` | file-path | 0.4.1 | none | 171 KB | [GHSA-wfr3-hf93-qgg3](https://github.com/advisories/GHSA-wfr3-hf93-qgg3) |
| `kaggle-mcp` | file-path | 0.1.0 | none | 7 KB | [GHSA-q882-jc55-6343](https://github.com/advisories/GHSA-q882-jc55-6343) |
| `auto-favicon` | url-fetch | 1.0.1 | none | 6 KB | [GHSA-vmh7-9c7h-2pgg](https://github.com/advisories/GHSA-vmh7-9c7h-2pgg) |
| `terminal-controller` | shell-command | 0.1.7 | none listed | 7 KB | [GHSA-h4rf-624j-gj33](https://github.com/advisories/GHSA-h4rf-624j-gj33) |

Two of these are awkward, and kept because dropping them would flatter the score. `wireshark-mcp` hands the path to another
program, which the scanner may not recognize as opening a file. `terminal-controller` exists to run commands, so its published
bug is also its purpose.

**This list leans towards file paths:** 8 of 10. A pass would say little about shell commands and URLs.

### Skipped

| Package | Why |
|---|---|
| `netlicensing-mcp` | Input changes which page of a fixed site is requested. The scanner only looks for input that chooses the site |
| `fast-mcp-telegram` | The bad input is a login token, not a tool's input |
| `mcpo-simple-server` | The affected version is not on PyPI |
| `mcp-server-git` | Already discussed in the first test |
| `mcp`, `fastmcp`, `litellm`, `langflow`, `chainlit` and similar | Libraries, clients and platforms, where the bug is not in a tool's input |

## Predictions

Written on 2026-12-29, before anything was downloaded. Claude wrote its own after seeing the other answers, except the one about
the most likely miss. For that question, Claude had described each bug and given a hint about what makes one hard to follow.

| Question | peteandrews1289 | Claude |
|---|---|---|
| Known bugs found, out of 10 | 8, given how much it has improved since the last test | 7 |
| High-confidence lines: how many, and how many of those are real mistakes? | Not sure how many, but they will mostly be real | About 12, of which 7 are real |
| Fixed versions that no longer report the bug, out of 4 | All 4 | 2 |
| Which known bug is most likely to be missed, and why? | `wireshark-mcp`, because it gives the folder to another program, which then writes the files | `flyto-core`, because one tool looks up which of hundreds of modules to run |
| Will the scanner pass? | Yes | No, narrowly: too few known bugs and fixed versions |

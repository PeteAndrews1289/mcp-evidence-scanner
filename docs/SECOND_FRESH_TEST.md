# Second fresh test

The [first fresh test](FRESH_TEST.md) was used to improve the scanner, so better scores on those servers prove little. This
test uses servers it has never scanned, and says in advance what counts as good enough.

**Result: it did not pass.** It found 5 of 10 known bugs, and the mark was 8.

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

## Results

Run on 2026-12-29 with the scanner as frozen. Claude judged every finding by reading the code, and nobody has spot-checked
those verdicts yet.

| Question | Pass mark | Result | Passed? |
|---|---|---|---|
| Does it find known bugs? | 8 of 10 | 5, and one more partly | **No** |
| Can high confidence be trusted? | Half are real mistakes | 5 of 32 | **No** |
| Does it notice when a bug is fixed? | 3 of 4 | 0 of the 1 it could be tested on | **No** |

### Known bugs

| Package | Found? | Notes |
|---|---|---|
| `notes-mcp` | Yes | Read, write and delete, all with high confidence |
| `auto-favicon` | Yes | The exact line, high confidence |
| `gemini-bridge` | Yes | The exact lines. The path it shows starts from the wrong input, `directory` and not `files` |
| `mkdocs-mcp-plugin` | Yes | Both tools the advisory names |
| `terminal-controller` | Yes | The exact lines |
| `kaggle-mcp` | Partly | Right tool and right cause, but it flagged opening the download and not the folder it creates or unpacks into |
| `pptagent` | No | Listed `self.empty_prs.save()` as a blind spot. It did flag a different published bug in the same server |
| `wireshark-mcp` | No | Did not recognize how this tool is registered, and said so |
| `praisonai` | No | **Found no tools at all.** The project has its own `@register_tool` |
| `flyto-core` | No | **Found no tools at all.** The project handles the MCP messages itself |

**The biggest problem comes before the analysis.** Three of the four missed bugs, and all of `mcp-clickhouse`, are in tools the scanner never
found. In each case it said the scan was incomplete, so none of them looked safe.

### Findings

High confidence is counted without the fixed versions, which are mostly the same code again. The scan reported 86 lines in all 19 files.

| Verdict | All lines | Without the fixed versions | High confidence |
|---|---|---|---|
| Real mistake | 11 | 11 | 5 |
| Intended access | 23 | 13 | 9 |
| Under review | 26 | 13 | 12 |
| False alarm | 26 | 22 | **6** |
| Total | 86 | 59 | 32 |

- **High confidence is much better than it was, but still fails.** In the first fresh test, 20 of 21 high-confidence lines were false
  alarms. Here it is 6 of 32. What drags it down now is access the tool is *meant* to have, such as a converter that opens the file you name.
- If all 12 lines under review turned out to be real, that would be 17 of 32 and a narrow pass. The rule was that they do not count.
- **One package gives 24 of the 32 high-confidence lines,** so this number says a lot about that package and little about the others.
- The most popular servers gave few alarms. Two had none at all, though for `mcp-clickhouse` that is because no tools were found.

### Fixed versions

This pass mark was badly worded. The bug has to be reported in the old version before its disappearance means anything.

| Package | Reported before? | Reported after the fix? |
|---|---|---|
| `gemini-bridge` | Yes | Yes. The fix keeps files inside `directory`, but the caller chooses `directory` too, so any file can still be reached. We think reporting it is right, though it counts as not recognized |
| `pptagent` | No | Cannot tell. It does recognize the fix for the other published bug |
| `praisonai`, `flyto-core` | No | Cannot tell |

Read literally, three of the four fixed versions no longer report the bug, which would be a pass. We do not count that.

### Predictions against results

| Question | peteandrews1289 | Claude | Result |
|---|---|---|---|
| Known bugs found | 8 | 7 | 5, and one partly |
| High-confidence lines | Mostly real | 12, of which 7 real | 32, of which 5 real |
| Fixes recognized | All 4 | 2 | 0, with only 1 testable |
| Most likely missed | `wireshark-mcp` | `flyto-core` | Both were missed |
| Pass? | Yes | No, narrowly | No, and not narrowly |

Both of us were too optimistic. Improving on the servers we had already studied told us less than we thought about new ones.

## What we changed afterwards

**The score above stands.** These servers have now been used to improve the scanner, so a better result on them proves little. A third
test needs new servers.

| Change | Why |
|---|---|
| Find tools registered in more ways, including by the project's own code | Three missed servers |
| Follow second names, as in `Client = WiresharkClient`, and functions inside functions | `wireshark-mcp`, `mcp-clickhouse`, `praisonai` |
| Report making, listing and unpacking into a folder that input chooses | `kaggle-mcp`, `pptagent`, `wireshark-mcp`, `notes-mcp` |
| Treat `assert` as a check, but with low confidence | It works, except that Python skips every `assert` when run with `-O` |

On the same servers, it now finds at least one dangerous call named in the advisory for all 10 known bugs. In `flyto-core` it finds two of the four
named modules, and lists the other two as blind spots. The `praisonai` and `pptagent` bugs are no longer reported in their fixed versions.
The other two still are: `gemini-bridge` for the reason above, and `flyto-core` because its folder check depends on settings.

**It also reports much more:** 198 lines and not 59, without the fixed versions. Of those, 104 come from `flyto-core`, which had
none before. No earlier finding was lost, in these or in the 28 packages from
the earlier tests.

One cause of false alarms was known: when input went into *one* field of an object, the scanner treated *every* field as input. It now gives
the other fields low confidence when it can see that only `__init__` sets them. In all 47 packages that moved 12 lines to low, 6 of them from high.
No line was hidden.

### The new lines, judged

Judged on 2026-12-30 by Claude, by reading the code. Nobody has spot-checked these verdicts either.

| Verdict | First 59 lines | 139 new lines | All 198 | High confidence, now |
|---|---|---|---|---|
| Real mistake | 11 | 29 | 40 | 17 |
| Intended access | 13 | 10 | 23 | 9 |
| Under review | 13 | 42 | 55 | 26 |
| False alarm | 22 | 58 | 80 | **5** |
| Total | 59 | 139 | 198 | 57 |

- **15 of the 55 under review have since proved real.** Later the same day we compared them with `flyto-core`'s security advisories. Other people had already
  reported these after the version we scanned came out. That makes 55 real of 198, or 28%. The table shows the verdicts from before we looked. The official
  score does not change, because none of the 15 were in the first 59 lines.
- **The extra lines were worth having.** The number of real mistakes went from 11 to 40. The share that is real hardly moved, from 19% to 20%.
- **Few high-confidence lines are false alarms:** 5 of 57. But only 17 are confirmed as real, so it would still miss that pass mark.
- **One function causes half of the false alarms.** In 41 of 80, `flyto-core` does confine the path, in a helper that only checks if a folder is
  set. One always is, but the scanner cannot tell, so it says medium confidence.
- **It was right for the wrong reason 9 times.** The code checks a URL and then follows redirects without checking again. The scanner flagged the right line, but
  said that input chooses the host. **Since then** it gives the right reason for 6 of the 9, and for 1 more after the URL check is reviewed. For the
  last 2, whose settings are put together at runtime, a review only gets it to say that it cannot tell whether redirects are followed. This changes the explanation. It does not find more bugs in these packages.
- **A finding that disappears is not always a fix understood.** Those 9 lines are gone in the fixed version because the scanner does not know the new
  function. We looked up 5 of them, and all 5 are listed as blind spots.

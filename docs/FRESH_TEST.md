# Fresh test

The servers in [REAL_WORLD_TEST.md](REAL_WORLD_TEST.md) were used to decide what to build, so scores on them flatter the
scanner. This test uses servers it has not been tuned on.

## Rules

1. The list, the predictions and the scanner are fixed before we look at any results.
2. The scanner is frozen at commit `559b0db`. Fixes come after the score is written down, and do not change it.
3. Code is only read. Nothing is installed or run.
4. Every finding is judged by hand, as a mistake, intended access, or a false alarm.
5. Possible new bugs are kept out of this file until the maintainers have been told.

## How the servers were chosen

Chosen on 2026-12-29, without looking at any of their code.

**Popular:** the five most downloaded packages with "mcp" in the name on the
[top PyPI packages list](https://hugovk.github.io/top-pypi-packages/) of 2026-12-01 that are servers with their own
tools and ship as plain Python. Libraries, proxies and servers we have already used were skipped.

**Known bugs:** from GitHub's reviewed advisories for Python, newest first: three for file paths, one for shell
commands and one for URLs. The bug has to be reachable through a tool's input, and be a kind the scanner claims to
find.

## Part A: popular servers

| Package | Version | Size | Downloads |
|---|---|---|---|
| `mcp-for-blender` | 2.7.1 | 308 KB | 3,044,445 |
| `mcp-server-time` | 2026.12.25 | 17 KB | 635,507 |
| `ha-mcp` | 10.0.1 | 4.5 MB | 630,666 |
| `postgres-mcp` | 0.4.0 | 101 KB | 550,657 |
| `lean-lsp-mcp` | 0.33.0 | 109 KB | 373,412 |

## Part B: servers with a published bug

| Package | Kind | Vulnerable | Fixed | Size | Advisory |
|---|---|---|---|---|---|
| `kicad-mcp-pro` | file-path | 4.20.0 | 4.20.1 | 1.5 MB each | [GHSA-wfmg-598x-58c5](https://github.com/advisories/GHSA-wfmg-598x-58c5) |
| `djust` | file-path | 1.2.3 | 1.2.4 | 9.4 MB each | [GHSA-r57g-mc79-8hj2](https://github.com/advisories/GHSA-r57g-mc79-8hj2) |
| `phantom-audio` | file-path | 1.3.0 | 1.3.1 | 0.1 MB each | [GHSA-52vm-mxx8-f227](https://github.com/advisories/GHSA-52vm-mxx8-f227) |
| `aws-mcp` | shell-command | 1.7.0 | none | 33 KB | [GHSA-fgmx-xfp3-w28p](https://github.com/advisories/GHSA-fgmx-xfp3-w28p) |
| `mcp-url-downloader` | url-fetch | 0.1.0 | none | 8 KB | [GHSA-h7xc-4mv8-59fj](https://github.com/advisories/GHSA-h7xc-4mv8-59fj) |

### Newer advisories that were skipped

| Package | Why |
|---|---|
| `mcp-shell-server`, `dbt-mcp` | Input smuggled in as a command option, which the README says the scanner does not detect |
| `stata-mcp` | Input injected into Stata's own language, not a shell |
| `blender-mcp` | The bad path comes from another website's reply, not from the tool's input |
| `codebase-memory-mcp` | Input smuggled in as a git option |

These are still real bugs that the scanner would miss. The score only covers the kinds it claims to find.

### What we already know

To check that each bug fits the rules, we read the advisory titles and the first lines of some of them. For `djust`
and `mcp-url-downloader` those lines name the function with the bug.

## Predictions

Written on 2026-12-29, before anything was downloaded. Claude had seen the other predictions before writing its own.

| Question | peteandrews1289 | Claude |
|---|---|---|
| Known bugs found, out of 5 | 1, maybe 2. It has had difficulty with new material | 3 |
| False alarms, counted once per line of code across all 13 files | 25. A few servers may dominate, but others can add some too | 40, mostly from the largest servers |
| Most common cause of false alarms | Similar to before: things it does not understand | Checks it does not understand, mainly helpers that answer yes or no |
| Which known bug is most likely to be missed | `aws-mcp` | `kicad-mcp-pro`, because the path may go to another program instead of a call the scanner knows |

## Results

Run on 2026-12-29 with the scanner as frozen. Claude judged every finding by reading the code, and nobody has
spot-checked those verdicts yet.

### Known bugs: 4 of 5 found, one of them only partly

| Package | Found? | Notes |
|---|---|---|
| `kicad-mcp-pro` | Yes | Three of the unsafe writes |
| `djust` | Yes | The exact line |
| `mcp-url-downloader` | Yes | One of its two requests, and one of its two tools |
| `phantom-audio` | Partly | Right tool and right cause, but it flagged the lock file and not the main audio writes |
| `aws-mcp` | No | Lost the trail at `self.backend.execute()`, which it listed as a blind spot |

### Findings: 91 lines

| Verdict | All 13 files | Without the three fixed versions |
|---|---|---|
| Real mistake | 7 | 7 |
| Intended access | 1 | 1 |
| False alarm | 57 | 27 |
| Under review | 26 | 13 |
| Total | 91 | 48 |

The fixed versions are mostly the same code again, so their false alarms are counted twice in the first column.

Why the 27 were false alarms:

| Cause | Lines |
|---|---|
| A safety check it did not understand | 14 |
| Input only picks from a list, or is looked up, and never becomes the path | 10 |
| Other | 3 |

### What this shows

- **It cannot tell when a bug is fixed.** All three fixed versions were still flagged.
- **High confidence means little.** Of 21 high-confidence lines, 20 were false alarms.
- **No findings does not mean safe.** It found none of the tools in `lean-lsp-mcp`, and said so.

### Predictions against results

| Question | peteandrews1289 | Claude | Result |
|---|---|---|---|
| Known bugs found | 1, maybe 2 | 3 | 4, one partly |
| False alarms, all 13 files | 25 | 40 | 57 |
| Most common cause | Things it does not understand | Checks, mainly yes/no helpers | Checks it does not understand, but few were yes/no helpers |
| Most likely missed | `aws-mcp` | `kicad-mcp-pro` | `aws-mcp` |

## After the test: recognizing the fixes

**The score above stands.** These servers have now been used to improve the scanner, so what follows is not a fair score.

We taught the scanner more ways of writing a folder check, and what a yes/no helper such as `is_inside(path)` proves.
Then we ran the old and new scanner on all 28 packages from both tests and compared every line.

| | Frozen scanner | After the change |
|---|---|---|
| Fixed versions where the published fix is recognized | 0 of 3 | **3 of 3** |
| Known bugs found | 4 of 5, one partly | 4 of 5, one partly |
| Findings | 91 | 79 |
| False alarms | 57 | **45** |
| High-confidence lines that are false alarms | 20 of 21 | 21 of 22 |

- All 12 lines that disappeared had been judged false alarms. No real mistake or line under review was lost.
- Nothing changed on the 15 packages from the [first test](REAL_WORLD_TEST.md).
- One false alarm went from medium to high confidence. Two inputs reach that line. The scanner now understands the
  check on one, which leaves the other: a search pattern that only picks from existing files.

What is left is mostly input that picks from a list and never becomes part of the path. Confidence is still not useful.

### Input that only picks

The next change separates input that *becomes* a path from input that only *chooses* one, as in `FILES[name]`. These
findings are still shown, but with low confidence and the reason. Only a list written out in the code counts as proof.

We do not hide them because of `kicad-mcp-pro`. Its published bug sits behind `if name not in variants: raise`, which looks
safe until you notice that the caller can add a variant with any name.

| | Before this change | After |
|---|---|---|
| Findings | 79 | 73 |
| False alarms | 45 | **39**, of which 16 are marked low |
| Real mistakes marked low | none | none |
| High-confidence lines that are false alarms | 21 of 22 | 13 of 14 |

- No line under review was lost or marked low.
- On the 15 packages from the first test, all 17 false alarms in `jupyter-mcp-server` went from medium to low. There is one new
  false alarm, in `windows-mcp`, because the scanner now also follows input that is stored on an object.
- Of the 13 high-confidence false alarms left, 6 are lookups through a function stored in an object, which the scanner
  cannot follow yet.

### Stored functions, and more dangerous calls

Two changes. The scanner now follows functions stored in objects, such as `Service(find=checked_path)`, and helpers that
always raise an error. It also knows many more calls that open files (Excel, audio, images, `shutil.copy`), including ones
run in another thread.

| | Before this change | After |
|---|---|---|
| Findings | 73 | **118** |
| Real mistakes | 7 | **12** |
| Access the tool is meant to have | 1 | 5 |
| Under review | 26 | 42 |
| False alarms | 39 | 59 |
| ...marked high / medium / low | 13 / 10 / 16 | **0** / 19 / 40 |
| High-confidence findings | 14 | 1, and it is real |

- **There are more false alarms than before.** Seeing more calls means more to be wrong about. Two thirds are marked low.
- The 5 new real lines are 4 file writes in `phantom-audio` that it missed in the fresh test, and one more line of the
  `mcp-url-downloader` bug.
- The two findings that disappeared, one per version of `kicad-mcp-pro`, were false alarms.
- **One high-confidence finding is too few to say that high confidence can be trusted.** Most of the real mistakes are
  medium. Only a new set of servers can test this.
- One person judged all of these lines by reading the code. Nobody has checked those judgements yet.

### Grouping by cause

The scanner now lists findings together when the dangerous value was put together in the same place. No finding was added, lost or
given another confidence.

| | Lines | Causes |
|---|---|---|
| These 13 packages | 118 | 79 |
| The 15 packages from the [first test](REAL_WORLD_TEST.md) | 164 | 41 |
| Real mistakes in these 13 packages | 12 | 7 |

- We predicted about 150 causes in total. There are 120.
- The first version had one group per version of `kicad-mcp-pro` that mixed lines under review with false alarms. In the false alarms the
  input only picked the path, so low-confidence findings now get groups of their own. No group mixes verdicts any more, but we
  changed the rule after seeing these packages. New ones will test it properly.
- **This does not make the scanner more accurate.** It makes the same findings quicker to read.

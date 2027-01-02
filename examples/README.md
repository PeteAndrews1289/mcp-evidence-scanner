# Examples

`vulnerable_demo.py` is an **intentionally vulnerable** MCP server. It is not meant to
run — it exists so the scanner has a realistic target to demonstrate on.

The `scan` GitHub Action points at this folder on every push, so the run's SARIF
artifact (and the Security tab, on a public repo) show a clean set of intentional
findings rather than noise. Scan it yourself from the repo root:

```
mcp-evidence scan examples
```

You should see three high-confidence taint findings and a poisoned tool description:

| Tool | Flaw | What the scanner reports |
|------|------|--------------------------|
| `ping_host` | input reaches a shell | shell-command (high) |
| `find_user` | input built into a SQL query, not a bound parameter | sql-injection (high) |
| `calculate` | input runs through `eval` | code-exec (high) |
| `read_note` | input used as a path, no confinement | file-path (high) |
| `summarize` | ordinary code, but a hidden instruction in its description | file-path (high) + injected-instruction |

For the labelled set used to score the scanner's own accuracy (precision/recall), see
[`corpus/`](../corpus) and `mcp-evidence evaluate corpus`.

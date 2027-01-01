"""Find newly published MCP servers to scan, so a survey always has a fresh queue.

Two sources, both read-only and first-party:
- GitHub's repository search, for Python repos that look like MCP servers, newest first.
- PyPI's feed of the newest packages, filtered to ones whose name or summary mentions MCP, each
  resolved to its GitHub repository through the package's own metadata.

The output is a deduplicated list of `owner/name`, ready for `survey --from`. Nothing here runs a
server's code; it only asks two public APIs what exists. The network calls live in two tiny functions
that the rest takes as arguments, so every parser and filter below is tested offline.
"""

from __future__ import annotations

import json
import re
import urllib.request

# A plain, honest agent string. Never the user's name or email -- this goes to third parties.
USER_AGENT = "mcp-evidence-scanner (discovery)"
GITHUB_SEARCH = "https://api.github.com/search/repositories"
PYPI_NEWEST = "https://pypi.org/rss/packages.xml"

_GITHUB_REPO = re.compile(r"github\.com[:/]+([A-Za-z0-9][\w.-]*)/([A-Za-z0-9][\w.-]*?)(?:\.git)?(?:[/#?].*)?$")
_ITEM = re.compile(r"<item>(.*?)</item>", re.S)
_TITLE = re.compile(r"<title>(.*?)</title>", re.S)
_DESCRIPTION = re.compile(r"<description>(.*?)</description>", re.S)


def _http_text(url: str, headers: dict | None = None) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310 (https, first-party)
        return response.read().decode("utf-8", "replace")


def _http_json(url: str, headers: dict | None = None):
    return json.loads(_http_text(url, headers))


def github_owner_repo(url: str) -> str | None:
    """`https://github.com/Owner/cool-mcp.git` -> `Owner/cool-mcp`. None if it is not a repo URL."""
    match = _GITHUB_REPO.search(url or "")
    if not match:
        return None
    owner, repo = match.group(1), match.group(2)
    if repo in ("", "sponsors") or owner in ("sponsors", "orgs", "topics", "search"):
        return None
    return f"{owner}/{repo}"


def parse_github(payload: dict) -> list[str]:
    return [item["full_name"] for item in payload.get("items", []) if item.get("full_name")]


def parse_pypi_rss(xml: str) -> list[str]:
    """Package names whose name or summary mentions MCP, from the newest-packages feed."""
    names = []
    for block in _ITEM.findall(xml):
        title = _TITLE.search(block)
        description = _DESCRIPTION.search(block)
        if not title:
            continue
        name = title.group(1).strip().split()[0]
        haystack = f"{title.group(1)} {description.group(1) if description else ''}".lower()
        if "mcp" in name.lower() or "model context protocol" in haystack:
            names.append(name)
    return names


def github_repos(query: str, limit: int, token: str | None = None, fetch=_http_json) -> list[str]:
    from urllib.parse import quote
    url = f"{GITHUB_SEARCH}?q={quote(query)}&sort=updated&order=desc&per_page={min(limit, 100)}"
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return parse_github(fetch(url, headers))[:limit]


def pypi_repo(name: str, fetch=_http_json) -> str | None:
    """The GitHub repository a PyPI package points to, from its own metadata."""
    try:
        info = fetch(f"https://pypi.org/pypi/{name}/json").get("info", {})
    except (OSError, ValueError):
        return None
    urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page") or ""]
    for url in urls:
        repo = github_owner_repo(url)
        if repo:
            return repo
    return None


def pypi_repos(limit: int, fetch_text=_http_text, fetch_json=_http_json) -> list[str]:
    repos = []
    for name in parse_pypi_rss(fetch_text(PYPI_NEWEST)):
        repo = pypi_repo(name, fetch_json)
        if repo:
            repos.append(repo)
        if len(repos) >= limit:
            break
    return repos


def discover(github: bool = True, pypi: bool = True, query: str = "mcp server language:python",
             limit: int = 30, token: str | None = None) -> list[str]:
    """Gather candidate `owner/name` repositories, newest first, without duplicates."""
    found: list[str] = []
    if github:
        found += github_repos(query, limit, token)
    if pypi:
        found += pypi_repos(limit)
    seen, unique = set(), []
    for repo in found:
        low = repo.lower()
        if low not in seen:
            seen.add(low)
            unique.append(repo)
    return unique

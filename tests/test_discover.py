"""Finding newly published MCP servers. The network is stubbed, so these run offline."""

from mcp_evidence import discover


def test_github_url_to_owner_repo():
    assert discover.github_owner_repo("https://github.com/Owner/cool-mcp") == "Owner/cool-mcp"
    assert discover.github_owner_repo("git@github.com:Owner/cool-mcp.git") == "Owner/cool-mcp"
    assert discover.github_owner_repo("https://github.com/Owner/cool-mcp/tree/main") == "Owner/cool-mcp"
    assert discover.github_owner_repo("https://example.com/not/github") is None
    assert discover.github_owner_repo("https://github.com/sponsors/Owner") is None


def test_parse_github_takes_full_names():
    payload = {"items": [{"full_name": "a/one"}, {"full_name": "b/two"}, {"name": "no-full-name"}]}
    assert discover.parse_github(payload) == ["a/one", "b/two"]


PYPI_RSS = """<rss><channel>
  <item><title>weather-mcp 1.0.0</title><description>A weather server</description></item>
  <item><title>ordinary-lib 2.3</title><description>Nothing to see</description></item>
  <item><title>contextguy 0.1</title><description>A Model Context Protocol server for notes</description></item>
</channel></rss>"""


def test_parse_pypi_rss_keeps_only_mcp_packages():
    # matched by name ("mcp") and by summary ("model context protocol"), skipping the unrelated one
    assert discover.parse_pypi_rss(PYPI_RSS) == ["weather-mcp", "contextguy"]


def test_github_repos_builds_the_query_and_limits(monkeypatch):
    seen = {}
    def fake(url, headers=None):
        seen["url"], seen["headers"] = url, headers
        return {"items": [{"full_name": f"o/r{i}"} for i in range(5)]}
    repos = discover.github_repos("mcp server language:python", limit=3, token="T", fetch=fake)
    assert repos == ["o/r0", "o/r1", "o/r2"]
    assert "mcp%20server" in seen["url"] and "per_page=3" in seen["url"]
    assert seen["headers"]["Authorization"] == "Bearer T"


def test_pypi_repo_reads_the_github_url_from_metadata():
    def fake(url):
        return {"info": {"project_urls": {"Homepage": "https://x.io", "Source": "https://github.com/o/repo"}}}
    assert discover.pypi_repo("weather-mcp", fetch=fake) == "o/repo"


def test_pypi_repo_is_none_without_a_github_link():
    def fake(url):
        return {"info": {"project_urls": {"Homepage": "https://x.io"}, "home_page": ""}}
    assert discover.pypi_repo("weather-mcp", fetch=fake) is None


def test_discover_dedupes_across_sources(monkeypatch):
    monkeypatch.setattr(discover, "github_repos", lambda *a, **k: ["o/one", "o/two"])
    monkeypatch.setattr(discover, "pypi_repos", lambda *a, **k: ["o/Two", "o/three"])
    assert discover.discover(limit=10) == ["o/one", "o/two", "o/three"]  # case-insensitive dedupe

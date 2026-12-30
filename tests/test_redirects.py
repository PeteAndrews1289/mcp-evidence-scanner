"""A check on a URL says nothing about where a redirect leads."""

import pytest

from mcp_evidence.scanner import scan_source

LISTED = "url = httpx.URL(x)\nif url.host not in {'a.com'}:\n    raise ValueError\n"
UNKNOWN_CHECK = "if is_private(x):\n    raise ValueError\nurl = x\n"


def scan(body, top=""):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    source = f"import httpx, requests, aiohttp, urllib.request\n{top}@server.tool()\nasync def t(x: str, o: str):\n{lines}"
    return [r for r in scan_source(source) if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "fetch, confidence",
    [
        ("httpx.get(url)", None),  # httpx does not follow redirects unless asked
        ("httpx.get(url, follow_redirects=True)", "medium"),
        ("httpx.get(url, follow_redirects=False)", None),
        ("httpx.get(url, follow_redirects=setting)", "low"),
        ("httpx.get(url, **options)", "low"),
        ("requests.get(url)", "medium"),  # requests does
        ("requests.get(url, allow_redirects=False)", None),
        ("requests.head(url)", None),
        ("requests.request('GET', url)", "medium"),
        ("urllib.request.urlopen(url)", "medium"),
        ("async with aiohttp.ClientSession() as s:\n    await s.get(url)", "medium"),
        ("async with aiohttp.ClientSession(connector=safe) as s:\n    await s.get(url)", "low"),
        ("async with httpx.AsyncClient(follow_redirects=True) as c:\n    await c.get(url)", "medium"),
        ("async with httpx.AsyncClient(follow_redirects=True) as c:\n    await c.get(url, follow_redirects=False)", None),
        ("async with httpx.AsyncClient() as c:\n    await c.get(url)", None),
        ("async with httpx.AsyncClient(follow_redirects=True, event_hooks=h) as c:\n    await c.get(url)", "low"),
        ("async with httpx.AsyncClient(event_hooks=h) as c:\n    await c.get(url)", None),
    ],
)
def test_a_listed_address_is_safe_only_if_redirects_are_not_followed(fetch, confidence):
    assert [r.confidence for r in scan(LISTED + fetch)] == ([confidence] if confidence else [])


def test_the_reason_names_the_redirect():
    [report] = scan(LISTED + "requests.get(url)")
    assert "never sees where they lead" in report.why and "Input chooses the host" not in report.why


@pytest.mark.parametrize("fetch, mentioned", [("requests.get(url)", "this follows redirects"), ("requests.get(url, **o)", "cannot tell"), ("httpx.get(url)", None)])
def test_a_check_we_do_not_understand_does_not_cover_redirects_either(fetch, mentioned):
    [report] = scan(UNKNOWN_CHECK + fetch)
    assert report.confidence == "medium"
    assert mentioned in report.why if mentioned else "redirect" not in report.why


@pytest.mark.parametrize("fetch", ["requests.get(x)", "httpx.get(x)"])
def test_no_check_at_all_is_still_high(fetch):
    [report] = scan(fetch)
    assert report.confidence == "high" and "Input chooses the host" in report.why


@pytest.mark.parametrize(
    "body",
    [
        "requests.get(f'https://api.example.com/{x}')",
        "if x not in ('https://a.com', 'https://b.com'):\n    raise ValueError\nrequests.get(x)",
    ],
)
def test_an_address_written_in_the_code_is_trusted_with_redirects(body):
    assert scan(body) == []


def test_two_branches_keep_only_what_both_prove():
    body = "url = httpx.URL(x)\nif o:\n    url = 'https://a.com/' + o\nelif url.host not in {'a.com'}:\n    raise ValueError\n"
    assert [r.confidence for r in scan(body + "requests.get(url)")] == ["medium"]
    assert scan(body + "httpx.get(url)") == []


def test_an_assert_on_the_host_still_gets_low_confidence():
    [report] = scan("url = httpx.URL(x)\nassert url.host in {'a.com'}\nhttpx.get(url)")
    assert report.confidence == "low" and "-O" in report.why


def test_a_client_made_in_one_function_says_nothing_about_another():
    top = "def fetch(url):\n    c = httpx.Client()\n    return c.get(url)\n"
    assert scan(LISTED + "c = httpx.Client(follow_redirects=True)\nfetch(url)", top) == []

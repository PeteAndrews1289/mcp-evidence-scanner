"""Turning a scan target into either a folder to read or a repository to clone."""

import pytest

from mcp_evidence.fetch import repo_url


@pytest.mark.parametrize(
    "ref, expected",
    [
        ("https://github.com/owner/name", "https://github.com/owner/name"),
        ("http://example.com/x/y.git", "http://example.com/x/y.git"),
        ("git@github.com:owner/name.git", "git@github.com:owner/name.git"),
        ("ssh://git@host/x/y", "ssh://git@host/x/y"),
        ("github.com/owner/name", "https://github.com/owner/name"),
        ("owner/name", "https://github.com/owner/name"),
        ("owner/name.py", "https://github.com/owner/name.py"),
    ],
)
def test_a_reference_becomes_a_git_url(ref, expected):
    assert repo_url(ref) == expected


@pytest.mark.parametrize("ref", ["server.py", "some/deep/path", "C:/tmp/thing", "just-a-name", "."])
def test_other_things_are_not_repositories(ref):
    assert repo_url(ref) is None


def test_an_existing_folder_wins_over_the_github_shorthand(tmp_path, monkeypatch):
    (tmp_path / "owner" / "name").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    assert repo_url("owner/name") is None        # a real folder, so scan it in place
    assert repo_url("owner/absent") == "https://github.com/owner/absent"

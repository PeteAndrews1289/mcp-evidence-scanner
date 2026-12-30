"""Will this web request follow a redirect to another address?

It matters because a check on a URL only sees the first address. The site there can answer "go to
http://127.0.0.1/ instead", and a library that follows redirects does so without running the check again.
"""

import ast

SETTINGS = {"follow_redirects", "allow_redirects"}
FOLLOWS_BY_DEFAULT = {"requests", "aiohttp", "urllib.request"}  # httpx does not
# A client made with one of these may look at every address it connects to, including after a redirect.
MAY_CHECK_EACH_STEP = {"event_hooks", "transport", "mounts", "connector"}


def follows_redirects(name, call, client):
    """True, False, or None if we cannot tell.

    `name` is the full name of the function, such as "httpx.get". `client` is the call that created
    the client it is used on, such as AsyncClient(follow_redirects=True), or None if there is no client.
    """
    library, _, method = name.rpartition(".")
    here, there = _setting(call), _setting(client) if client else "not set"
    follows = here if here != "not set" else there
    if follows == "not set":
        follows = library in FOLLOWS_BY_DEFAULT and method != "head"
    if follows and client and any(keyword.arg in MAY_CHECK_EACH_STEP for keyword in client.keywords):
        return None
    return follows


def _setting(call):
    """What this call says about redirects: True, False, None for "decided at runtime", or "not set"."""
    for keyword in call.keywords:
        if keyword.arg in SETTINGS:
            return bool(keyword.value.value) if isinstance(keyword.value, ast.Constant) else None
    return None if any(keyword.arg is None for keyword in call.keywords) else "not set"  # get(url, **options)

import httpx

from pts.scanners import SCANNERS
from pts.scanners.username import Status, classify
from pts.scanners.username_sites import SITES, Site


def resp(code=200, json=None, text=None):
    req = httpx.Request("GET", "https://x.test/")
    if json is not None:
        return httpx.Response(code, json=json, request=req)
    return httpx.Response(code, text=text or "", request=req)


def test_catalogue_has_20_plus_unique_sites():
    names = [s.name for s in SITES]
    assert len(names) >= 20 and len(names) == len(set(names))
    for s in SITES:
        assert "{u}" in s.profile_url and s.check in {
            "status",
            "json_empty",
            "json_key",
            "text_absent",
            "text_present",
        }


def test_classify_modes():
    st = Site("A", "https://a/{u}", "x")
    assert classify(st, resp(200))[0] is Status.found
    assert classify(st, resp(404))[0] is Status.missing
    assert classify(st, resp(429))[0] is Status.unknown
    assert classify(st, resp(503))[0] is Status.unknown

    je = Site("B", "https://b/{u}", "x", check="json_empty", json_path=("them", 0))
    assert classify(je, resp(json={"them": [None]}))[0] is Status.missing
    assert classify(je, resp(json={"them": [{"id": 1}]}))[0] is Status.found

    hn = Site("HN", "https://c/{u}", "x", check="json_key")
    assert classify(hn, resp(json=None, text="null"))[0] is Status.missing
    assert classify(hn, resp(json={"id": "pg"}))[0] is Status.found

    wiki = Site(
        "W", "https://w/{u}", "x", check="json_key", json_path=("query", "users", 0, "missing")
    )
    assert (
        classify(wiki, resp(json={"query": {"users": [{"name": "X", "missing": ""}]}}))[0]
        is Status.missing
    )
    assert (
        classify(wiki, resp(json={"query": {"users": [{"name": "X", "userid": 1}]}}))[0]
        is Status.found
    )

    ta = Site("S", "https://s/{u}", "x", check="text_absent", markers=("not be found",))
    assert classify(ta, resp(text="profile could not be found"))[0] is Status.missing
    assert classify(ta, resp(text="hello"))[0] is Status.found

    tp = Site("T", "https://t/{u}", "x", check="text_present", markers=("tgme_page_title",))
    assert classify(tp, resp(text="<div class=tgme_page_title>"))[0] is Status.found
    assert classify(tp, resp(text="<div>"))[0] is Status.missing


async def test_scanner_end_to_end(make_http):
    def handler(request: httpx.Request):
        if request.url.host == "api.github.com":
            return httpx.Response(200, json={"login": "alice"})
        if request.url.host == "gitlab.com":
            return httpx.Response(200, json=[{"id": 1}])
        if request.url.host == "codeberg.org":
            return httpx.Response(429)
        if request.url.host == "lichess.org":
            raise httpx.ConnectError("boom")
        return httpx.Response(404)

    client = make_http(handler)
    result = await SCANNERS["username"].run("@alice", {"http_client": client})
    await client.aclose()
    accounts = {f.raw["site"] for f in result.findings if f.category == "account"}
    assert accounts == {"GitHub", "GitLab"}
    grouped = [e for e in result.errors if e.startswith("couldn't check")]
    assert len(grouped) == 1 and "Codeberg (rate limited)" in grouped[0]
    assert "Lichess (ConnectError)" in grouped[0]
    assert any(e.startswith("Reddit not checked") for e in result.errors)
    assert result.findings[-1].category == "summary"
    assert result.finished_at is not None
    # serialisable the way the worker stores it
    assert result.model_dump(mode="json")["scanner"] == "username"


async def test_invalid_username_is_skipped_per_site(make_http):
    client = make_http(lambda r: httpx.Response(200))
    result = await SCANNERS["username"].run(
        "a", {"http_client": client, "sites": ["Docker Hub", "GitHub"]}
    )
    await client.aclose()
    assert [f.raw["site"] for f in result.findings if f.category == "account"] == ["GitHub"]
    assert "Docker Hub" in result.findings[-1].raw["skipped"]


def test_bot_challenge_is_inconclusive():
    st = Site("A", "https://a/{u}", "x")
    r = httpx.Response(
        200,
        text="<html><title>Client Challenge</title>",
        headers={"content-type": "text/html"},
        request=httpx.Request("GET", "https://a/"),
    )
    assert classify(st, r) == (Status.unknown, "bot challenge")


async def test_token_sent_when_configured(make_http):
    seen = {}

    def handler(request):
        seen[request.url.host] = request.headers.get("authorization")
        return httpx.Response(404)

    client = make_http(handler)
    await SCANNERS["username"].run(
        "alice",
        {"http_client": client, "sites": ["GitHub", "GitLab"], "tokens": {"GITHUB_TOKEN": "t0k"}},
    )
    await client.aclose()
    assert seen == {"api.github.com": "Bearer t0k", "gitlab.com": None}


async def test_bluesky_400_means_missing(make_http):
    client = make_http(lambda r: httpx.Response(400, json={"error": "InvalidRequest"}))
    result = await SCANNERS["username"].run(
        "nobody-x", {"http_client": client, "sites": ["Bluesky"]}
    )
    await client.aclose()
    assert not result.errors and result.findings[-1].raw["found"] == []


async def test_reddit_uses_oauth_when_keys_set(make_http):
    import pts.scanners.username as un

    un._reddit_tokens.clear()
    seen = []

    def handler(request: httpx.Request):
        seen.append((request.method, request.url.host, request.headers.get("authorization", "")))
        if request.url.host == "www.reddit.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if request.url.path == "/user/jodoe/about":
            return httpx.Response(200, json={"data": {"name": "jodoe"}})
        return httpx.Response(404)

    client = make_http(handler)
    opts = {"http_client": client, "sites": ["Reddit"],
            "reddit_client_id": "id", "reddit_client_secret": "sec"}  # fmt: skip
    found = await SCANNERS["username"].run("jodoe", opts)
    missing = await SCANNERS["username"].run("nobody", opts)
    await client.aclose()
    assert [f.raw["site"] for f in found.findings if f.category == "account"] == ["Reddit"]
    assert not any(f.category == "account" for f in missing.findings)
    assert seen[0][:2] == ("POST", "www.reddit.com") and seen[0][2].startswith("Basic ")
    assert seen[1] == ("GET", "oauth.reddit.com", "Bearer tok")
    assert sum(1 for m, h, _ in seen if h == "www.reddit.com") == 1  # token reused

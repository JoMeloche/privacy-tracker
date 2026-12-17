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
        if request.url.host == "www.reddit.com":
            return httpx.Response(429)
        if request.url.host == "pypi.org":
            raise httpx.ConnectError("boom")
        return httpx.Response(404)

    client = make_http(handler)
    result = await SCANNERS["username"].run("@alice", {"http_client": client})
    await client.aclose()
    accounts = {f.raw["site"] for f in result.findings if f.category == "account"}
    assert accounts == {"GitHub", "GitLab"}
    assert any("Reddit" in e for e in result.errors) and any("PyPI" in e for e in result.errors)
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

import httpx

from pts.scanners import SCANNERS
from pts.scanners.everything import classify_entries, name_to_usernames


def test_classify_entries():
    got = classify_entries(
        "jo@example.com\n@jomeloche, Jo Meloche ; https://www.example.org/about\n\nmailto:A@B.io\nx"
    )
    assert got == {
        "emails": ["jo@example.com", "a@b.io"],
        "usernames": ["jomeloche"],
        "names": ["Jo Meloche"],
        "domains": ["https://www.example.org/about"],
        "addresses": [],
        "phones": [],
    }


def test_name_to_usernames():
    assert name_to_usernames("Jöe Ann Smith") == [
        "joeannsmith",
        "joesmith",
        "joe.smith",
        "joe_smith",
    ]
    assert name_to_usernames("Madonna") == ["madonna"]


async def test_everything_runs_each_kind(make_http):
    hosts = []

    def handler(request: httpx.Request):
        hosts.append((request.url.host, request.url.path))
        if request.url.host == "api.github.com" and request.url.path in (
            "/users/jodoe",
            "/users/jdoe",
        ):
            return httpx.Response(200, json={})
        if request.url.host == "crt.sh":
            return httpx.Response(200, json=[{"name_value": "www.example.org"}])
        return httpx.Response(404)

    class NoDNS:
        async def resolve(self, name, rtype):
            import dns.resolver

            raise dns.resolver.NoAnswer

    client = make_http(handler)
    result = await SCANNERS["everything"].run(
        "jo.doe@example.com\njodoe\nJo Doe\nexample.org",
        {"http_client": client, "sites": ["GitHub"], "resolver": NoDNS(), "emails": False},
    )
    await client.aclose()

    by_input = {}
    for f in result.findings:
        by_input.setdefault(f.raw.get("input"), set()).add(f.category)
    assert "account" in by_input["jodoe"]
    assert "subdomain" in by_input["example.org"]
    # "Jo Doe" -> jodoe (already searched, skipped), jo.doe, jo_doe, jdoe
    name_accounts = [f for f in result.findings if f.raw.get("input") == "Jo Doe"]
    assert [f.value for f in name_accounts] == ["https://github.com/jdoe"]
    assert "guessed from the name" in name_accounts[0].title
    # jodoe is searched once, not again for the name
    assert sum(f.value == "https://github.com/jodoe" for f in result.findings) == 1
    assert any(h == ("api.xposedornot.com", "/v1/breach-analytics") for h in hosts)
    assert result.findings[-1].category == "summary"


async def test_everything_empty():
    result = await SCANNERS["everything"].run("  ", {})
    assert result.errors and result.findings == []


def test_new_scan_page_offers_everything_first(make_client):
    from conftest import login

    client = make_client()
    login(client)
    page = client.get("/scans/new").text
    assert page.index('value="everything"') < page.index('value="username"')
    assert page.count('name="target"') == 1  # one box for every scan type
    kinds = {s["name"]: s["target_kind"] for s in client.get("/api/scanners").json()}
    assert kinds["email"] == "email" and kinds["everything"] == "mixed"


async def test_everything_groups_repeated_problems(make_http):
    client = make_http(lambda r: httpx.Response(503))
    result = await SCANNERS["everything"].run(
        "alpha1\nbeta22\ngamma3\ndelta4",
        {"http_client": client, "sites": ["GitHub", "Reddit"], "search_engines": "duckduckgo"},
    )
    await client.aclose()
    grouped = [e for e in result.errors if "couldn't check 1 site(s): GitHub (HTTP 503)" in e]
    assert grouped == [
        "alpha1, beta22, gamma3 and 1 more: couldn't check 1 site(s): GitHub (HTTP 503)"
    ]
    assert sum(e.startswith("Reddit not checked") for e in result.errors) == 1

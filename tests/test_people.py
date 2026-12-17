import httpx

from pts.scanners import SCANNERS
from pts.scanners.everything import classify_entries
from pts.scanners.people import Person, build_queries, check_person, is_phone, phone_variants


def test_classify_addresses_and_phones():
    got = classify_entries(
        "Jo Meloche\n123 Rue Main, Apt 4, Montreal QC\n+1 (514) 555-0199\njo@x.com"
    )
    assert got["names"] == ["Jo Meloche"]
    assert got["addresses"] == ["123 Rue Main, Apt 4, Montreal QC"]
    assert got["phones"] == ["+1 (514) 555-0199"]
    assert got["emails"] == ["jo@x.com"]


def test_phone_helpers():
    assert is_phone("514-555-0199") and not is_phone("jomeloche") and not is_phone("2024")
    assert phone_variants("+1 (514) 555-0199") == ["514-555-0199", "(514) 555-0199"]


def test_build_queries():
    q = build_queries(Person(["Jo Meloche"], ["123 Rue Main, Montreal"], ["5145550199"]))
    queries = [x[1] for x in q]
    assert queries[0] == '"Jo Meloche" "123 Rue Main"'
    assert '"Jo Meloche" "514-555-0199"' in queries
    assert '"514-555-0199" OR "(514) 555-0199"' in queries


async def test_no_engine_answers_gives_manual_links(make_http):
    errors = []
    client = make_http(lambda r: httpx.Response(500))
    opts = {"search_engines": "searxng,brave,duckduckgo", "searxng_url": "http://sx.test",
            "brave_api_key": ""}  # fmt: skip
    found = await check_person(client, Person(["Jo Meloche"]), opts, errors)
    await client.aclose()
    assert found and all(f.category == "people.search_link" for f in found)
    assert found[0].source_url.startswith("https://duckduckgo.com/?q=")
    assert errors and "searxng" in errors[0] and "duckduckgo" in errors[0]


async def test_web_search_flags_brokers_and_exposed_address(make_http):
    seen = []

    def handler(request: httpx.Request):
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "web": {
                    "results": [
                        {
                            "url": "https://www.spokeo.com/Jo-Meloche/123",
                            "title": "Jo Meloche, 41",
                            "description": "Lives at <strong>123 Rue Main</strong>, Montreal",
                        },
                        {
                            "url": "https://www.whitepages.com/name/Jo-Meloche",
                            "title": "Jo Meloche",
                            "description": "Find phone and address",
                        },
                        {
                            "url": "https://blog.example.com/post",
                            "title": "Jo Meloche wins chess cup",
                            "description": "Local news",
                        },
                        {
                            "url": "https://forum.example.net/t/1",
                            "title": "call 514-555-0199",
                            "description": "",
                        },
                    ]
                }
            },
        )

    client = make_http(handler)
    errors = []
    person = Person(["Jo Meloche"], ["123 Rue Main, Montreal"], ["514 555 0199"])
    found = await check_person(
        client,
        person,
        {"brave_api_key": "k", "max_web_searches": 2, "search_engines": "brave"},
        errors,
    )
    await client.aclose()

    assert len(seen) == 2 and seen[0].headers["X-Subscription-Token"] == "k"
    by_url = {f.value: f for f in found}
    assert "https://blog.example.com/post" not in by_url  # only shares the name
    spokeo = by_url["https://www.spokeo.com/Jo-Meloche/123"]
    assert spokeo.category == "people.listing" and spokeo.severity == "high"
    assert spokeo.raw["exposed"] == ["address"] and spokeo.raw["broker_id"]
    wp = by_url["https://www.whitepages.com/name/Jo-Meloche"]
    assert wp.category == "people.listing" and wp.severity == "medium"
    forum = by_url["https://forum.example.net/t/1"]
    assert forum.category == "people.mention" and forum.raw["exposed"] == ["phone"]
    assert not errors and spokeo.raw["engine"] == "brave"


async def test_everything_includes_people_check(make_http):
    client = make_http(lambda r: httpx.Response(404))
    result = await SCANNERS["everything"].run(
        "Jo Meloche\n123 Rue Main, Montreal",
        {"http_client": client, "search_engines": "duckduckgo", "sites": ["GitHub"]},
    )
    await client.aclose()
    links = [f for f in result.findings if f.category == "people.search_link"]
    assert links and links[0].raw["input"] == "name / address / phone"

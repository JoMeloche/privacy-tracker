import hashlib

import httpx
import pytest

from pts.scanners import SCANNERS
from pts.scanners.email import normalize_email


def test_normalize_email():
    assert normalize_email(" <Jo@Example.COM> ") == "jo@example.com"
    assert normalize_email("mailto:a.b+c@x.io") == "a.b+c@x.io"
    for bad in ("jo", "jo@", "@x.com", "jo@localhost", "a b@x.com"):
        with pytest.raises(ValueError):
            normalize_email(bad)


def handler_factory(seen):
    sha = hashlib.sha256(b"jo.doe@example.com").hexdigest()

    def handler(request: httpx.Request):
        host, path = request.url.host, request.url.path
        seen.append((host, path, dict(request.headers)))
        if host == "api.xposedornot.com":
            return httpx.Response(
                200,
                json={
                    "ExposedBreaches": {
                        "breaches_details": [
                            {
                                "breach": "Adobe",
                                "domain": "adobe.com",
                                "xposed_data": "Emails;Passwords",
                                "xposed_date": "2013",
                                "xposed_records": 152000000,
                            },
                            {"breach": "Canva", "xposed_data": "Emails;Names"},
                        ]
                    }
                },
            )
        if host == "haveibeenpwned.com" and "breachedaccount" in path:
            return httpx.Response(
                200,
                json=[
                    {"Name": "Adobe", "Title": "Adobe", "DataClasses": ["Passwords"]},
                    {"Name": "LinkedIn", "Title": "LinkedIn", "DataClasses": ["Emails"]},
                ],
            )
        if host == "haveibeenpwned.com":
            return httpx.Response(404)
        if host == "api.gravatar.com" and path.endswith(sha):
            return httpx.Response(
                200,
                json={
                    "display_name": "Jo",
                    "location": "Montreal",
                    "profile_url": "https://gravatar.com/jo",
                },
            )
        if host == "keys.openpgp.org":
            return httpx.Response(200, text="-----BEGIN PGP PUBLIC KEY BLOCK-----\n...")
        if host == "api.github.com" and path == "/search/commits":
            return httpx.Response(
                200,
                json={
                    "total_count": 3,
                    "items": [
                        {"repository": {"full_name": "jo/dotfiles"}, "author": {"login": "jodoe"}}
                    ],
                },
            )
        if host == "gitlab.com" and request.url.params.get("username") == "jo.doe":
            return httpx.Response(200, json=[{"id": 1}])  # GitHub doesn't allow dots in names
        return httpx.Response(404)

    return handler


async def test_email_scan_all_sources(make_http):
    seen = []
    client = make_http(handler_factory(seen))
    result = await SCANNERS["email"].run(
        "Jo.Doe@example.com",
        {
            "http_client": client,
            "hibp_api_key": "k",
            "github_token": "",
            "sites": ["GitHub", "GitLab"],
        },
    )
    await client.aclose()
    assert result.target == "jo.doe@example.com"
    breaches = [f for f in result.findings if f.category == "breach"]
    assert sorted(f.value for f in breaches) == [
        "Adobe",
        "Canva",
        "LinkedIn",
    ]  # Adobe de-duplicated
    assert next(f for f in breaches if f.value == "Adobe").severity == "high"
    cats = {f.category for f in result.findings}
    assert {"profile", "code", "account", "summary"} <= cats
    gravatar = next(f for f in result.findings if "Gravatar" in f.title)
    assert gravatar.raw["location"] == "Montreal" and gravatar.severity == "medium"
    account = next(f for f in result.findings if f.category == "account")
    assert "may be someone else" in account.title and account.raw["via"] == "email local part"
    hibp_req = next(h for host, path, h in seen if host == "haveibeenpwned.com")
    assert hibp_req["hibp-api-key"] == "k"
    assert not any("Have I Been Pwned skipped" in e for e in result.errors)


async def test_email_scan_without_key_and_rate_limits(make_http):
    def handler(request):
        if request.url.host == "api.xposedornot.com":
            return httpx.Response(429)
        return httpx.Response(404)

    client = make_http(handler)
    result = await SCANNERS["email"].run(
        "info@example.com", {"http_client": client, "hibp_api_key": "", "xon_spacing": 0}
    )
    await client.aclose()
    assert any("XposedOrNot: hourly or daily limit reached" in e for e in result.errors)
    assert any("PTS_HIBP_API_KEY" in e for e in result.errors)
    # role address: no username discovery on "info"
    assert not any(f.category == "account" for f in result.findings)
    assert result.findings[-1].category == "summary"


async def test_bad_email():
    result = await SCANNERS["email"].run("not-an-email", {})
    assert result.errors and not result.findings


async def test_xposedornot_waits_and_retries(make_http, monkeypatch):
    import pts.scanners.email as em

    slept = []

    async def fake_sleep(sec):
        slept.append(sec)

    monkeypatch.setattr(em.asyncio, "sleep", fake_sleep)
    calls = []

    def handler(request):
        calls.append(request.url.host)
        if len(calls) == 1:
            return httpx.Response(429, headers={"retry-after": "3"})
        return httpx.Response(404)

    client = make_http(handler)
    assert await em.xposedornot(client, "a@b.co", spacing=0) == []
    await client.aclose()
    assert calls == ["api.xposedornot.com", "api.xposedornot.com"] and 3.0 in slept

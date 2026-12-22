"""Phone, leak, exposed-document and domain-monitoring scanners (all offline)."""

from datetime import UTC, datetime, timedelta

import dns.resolver
import httpx
import pytest

from pts.scanners import SCANNERS
from pts.scanners.documents import build_queries as doc_queries
from pts.scanners.documents import classify_result, extension
from pts.scanners.domainwatch import (
    CertInfo,
    LookalikeRecord,
    cert_findings,
    first_seen,
    label_variants,
    lookalike_candidates,
    lookalike_finding,
    split_domain,
)
from pts.scanners.leaks import build_queries as leak_queries
from pts.scanners.leaks import classify_term, find_credentials, mask, raw_url
from pts.scanners.phone import describe, number_variants, parse_phone

BRAVE = {"search_engines": "brave", "brave_api_key": "k"}


def brave(results):
    return httpx.Response(200, json={"web": {"results": results}})


class FakeRR:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text


class FakeResolver:
    def __init__(self, zone):
        self.zone = zone

    async def resolve(self, name, rtype):
        try:
            return [FakeRR(v) for v in self.zone[(name, rtype)]]
        except KeyError:
            raise dns.resolver.NXDOMAIN from None


# ------------------------------------------------------------------ phone ---


def test_phone_parse_and_describe():
    num = parse_phone("(514) 555-0199", "CA")
    info = describe(num)
    assert info["e164"] == "+15145550199"
    assert info["region"] == "CA" and info["location"] == "Quebec"
    assert number_variants(num)[:2] == ["514-555-0199", "(514) 555-0199"]
    assert describe(parse_phone("0044 7911 123456"))["line_type"] == "mobile"
    with pytest.raises(ValueError):
        parse_phone("not a number")


async def test_phone_scan_flags_listings(make_http):
    def handler(request):
        assert request.url.host == "api.search.brave.com"
        return brave(
            [
                {"url": "https://www.spokeo.com/514-555-0199", "title": "Jo M", "description": ""},
                {"url": "https://800notes.com/Phone.aspx/1-514-555-0199", "title": "who called"},
                {"url": "https://blog.example/contact", "title": "Call 514 555 0199"},
                {"url": "https://wa.me/15145550199", "title": "Chat on WhatsApp"},
                {"url": "https://news.example/other", "title": "Unrelated page"},
            ]
        )

    client = make_http(handler)
    result = await SCANNERS["phone"].run("+1 514-555-0199", {**BRAVE, "http_client": client})
    await client.aclose()
    by_url = {f.value: f for f in result.findings}
    assert by_url["https://www.spokeo.com/514-555-0199"].category == "people.listing"
    assert by_url["https://www.spokeo.com/514-555-0199"].raw["exposed"] == ["phone"]
    assert by_url["https://800notes.com/Phone.aspx/1-514-555-0199"].category == "phone.caller_id"
    assert by_url["https://blog.example/contact"].category == "phone.mention"
    assert by_url["https://wa.me/15145550199"].category == "phone.messaging"
    assert "https://news.example/other" not in by_url
    assert result.findings[0].severity == "high"
    assert any(f.category == "phone.info" for f in result.findings)


async def test_phone_scan_bad_input():
    result = await SCANNERS["phone"].run("hello", {"web_search": False})
    assert result.errors and not result.findings


# ------------------------------------------------------------------ leaks ---


def test_leak_helpers():
    assert classify_term("jo@example.com") == "email"
    assert classify_term("example.com") == "domain"
    assert classify_term("@jomeloche") == "username"
    assert mask("hunter22") == "h••••••2"
    assert raw_url("https://pastebin.com/AbC123") == "https://pastebin.com/raw/AbC123"
    assert raw_url("https://rentry.co/xyz") == "https://rentry.co/xyz/raw"
    assert raw_url("https://example.com/x") is None
    queries = [q for _, q in leak_queries("example.com", "domain")]
    assert all('"@example.com"' in q for q in queries)
    assert any("site:pastebin.com" in q for q in queries)


def test_find_credentials_masks_secrets():
    text = (
        "header\njo@x.com:hunter22\nsomeone@y.com:abc12345\n"
        "user = jo@x.com\npassword = s3cretpw\njo@x.com:other@z.com\n"
    )
    found = find_credentials(text, "jo@x.com")
    assert found == ["jo@x.com:h••••••2", "password = s••••••w"]
    assert not any("hunter22" in f or "s3cretpw" in f for f in found)


async def test_leak_scan_confirms_pastes(make_http):
    def handler(request):
        host, path = request.url.host, request.url.path
        if host == "api.search.brave.com":
            q = request.url.params["q"]
            if "site:pastebin.com" in q:
                return brave(
                    [
                        {"url": "https://pastebin.com/AAAA1111", "title": "combo"},
                        {"url": "https://pastebin.com/BBBB2222", "title": "nothing"},
                    ]
                )
            return brave([])
        if host == "pastebin.com" and path == "/raw/AAAA1111":
            return httpx.Response(200, text="list\njo@example.com:Winter2024!\n")
        if host == "pastebin.com" and path == "/raw/BBBB2222":
            return httpx.Response(200, text="no match here")
        if host == "grep.app":
            return httpx.Response(
                200,
                json={
                    "hits": {
                        "total": 1,
                        "hits": [{"repo": {"raw": "acme/site"}, "path": {"raw": "config.yml"}}],
                    }
                },
            )
        return httpx.Response(404)

    client = make_http(handler)
    result = await SCANNERS["leaks"].run(
        "jo@example.com", {**BRAVE, "http_client": client, "github_token": ""}
    )
    await client.aclose()
    cats = [f.category for f in result.findings]
    assert cats[0] == "leak.advice"
    creds = [f for f in result.findings if f.category == "leak.credentials"]
    assert [f.value for f in creds] == ["https://pastebin.com/AAAA1111"]
    assert "Winter2024!" not in str(creds[0].raw)
    assert not any(f.value == "https://pastebin.com/BBBB2222" for f in result.findings)
    code = [f for f in result.findings if f.category == "leak.code"]
    assert code and code[0].source_url == "https://github.com/acme/site/blob/HEAD/config.yml"
    assert any("PTS_GITHUB_TOKEN" in e for e in result.errors)


# -------------------------------------------------------------- documents ---


def test_document_helpers():
    assert extension("https://x.com/files/Report.PDF?x=1") == "pdf"
    assert extension("https://x.com/") == ""
    labels = [label for label, _, _ in doc_queries("x.com")]
    assert "spreadsheets" in labels and "open folders" in labels
    assert classify_result("https://x.com/db.sql", "", "data and backups")[2] == "high"
    cat, title, sev = classify_result("https://x.com/a.pdf", "CONFIDENTIAL memo", "documents")
    assert sev == "high" and "confidential" in title


async def test_document_scan(make_http):
    def handler(request):
        host, path = request.url.host, request.url.path
        if host == "api.search.brave.com":
            q = request.url.params["q"]
            if "filetype:xlsx" in q:
                return brave(
                    [
                        {"url": "https://example.com/hr/salaries.xlsx", "title": "Salaries"},
                        {"url": "https://example.com/about", "title": "ignored, not a file"},
                        {"url": "https://other.com/x.xlsx", "title": "ignored, other domain"},
                    ]
                )
            return brave([])
        if host == "example.com" and path == "/.env":
            return httpx.Response(200, text="DB_HOST=db\nDB_PASSWORD=secret\n# comment\n")
        if host == "example.com" and path == "/.git/config":  # soft 404 page
            return httpx.Response(200, text="<!doctype html><title>Not found</title>")
        if host == "example.com" and path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /admin/\nDisallow: /css/\n")
        return httpx.Response(404)

    client = make_http(handler)
    result = await SCANNERS["documents"].run(
        "example.com", {**BRAVE, "http_client": client, "metadata": False}
    )
    await client.aclose()
    values = {f.value: f for f in result.findings}
    assert values["https://example.com/.env"].severity == "high"
    assert "https://example.com/.git/config" not in values
    assert "https://example.com/hr/salaries.xlsx" in values
    assert "https://example.com/about" not in values
    assert "https://other.com/x.xlsx" not in values
    assert values["/admin/"].category == "document.robots"


# ------------------------------------------------------------ domainwatch ---


def test_lookalike_generation():
    assert split_domain("shop.example.co.uk") == ("example", "co.uk")
    v = label_variants("modern")
    assert v["rnodern"] == "homoglyph" and v["modem"] == "homoglyph"
    assert v["mdoern"] == "transposition" and v["moder"] == "omission"
    assert "modern-login" in v and "modern" not in v
    cands = lookalike_candidates("example.com", limit=50)
    assert len(cands) == 50 and cands[0][1] == "other TLD"
    assert ("example.com", "other TLD") not in cands


def test_lookalike_severity():
    own = {"1.2.3.4"}
    assert (
        lookalike_finding(LookalikeRecord("a.net", "x", a=["9.9.9.9"], mx=["10 mx."]), own).severity
        == "high"
    )
    assert lookalike_finding(LookalikeRecord("a.net", "x", a=["9.9.9.9"]), own).severity == "medium"
    assert lookalike_finding(LookalikeRecord("a.net", "x", ns=["ns."]), own).severity == "low"
    assert lookalike_finding(LookalikeRecord("a.net", "x", a=["1.2.3.4"]), own).severity == "info"


def test_cert_findings():
    now = datetime(2026, 12, 21, tzinfo=UTC)
    soon = CertInfo("x.com", now + timedelta(days=5), "Let's Encrypt", ["x.com"])
    assert cert_findings(soon, now)[0].severity == "high"
    ok = CertInfo("x.com", now + timedelta(days=80), "Let's Encrypt", ["x.com"])
    assert cert_findings(ok, now)[0].severity == "info"
    bad = CertInfo("x.com", now + timedelta(days=20), "Self", [], verify_error="self-signed")
    sev = [f.severity for f in cert_findings(bad, now)]
    assert sev == ["high", "medium"]


def test_first_seen():
    rows = [
        {"name_value": "a.x.com\nb.x.com", "not_before": "2026-01-01T00:00:00"},
        {"name_value": "a.x.com", "not_before": "2025-01-01T00:00:00"},
        {"dns_names": ["c.x.com"], "not_before": "2026-12-01T00:00:00Z"},
    ]
    seen = first_seen(rows, "x.com")
    assert seen["a.x.com"].year == 2025 and seen["c.x.com"].month == 12 and len(seen) == 3


async def test_domainwatch_end_to_end(make_http):
    recent = (datetime.now(UTC) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S")
    zone = {
        ("example.com", "A"): ["1.2.3.4"],
        ("example.net", "A"): ["6.6.6.6"],
        ("example.net", "NS"): ["ns1.evil."],
        ("example.net", "MX"): ["10 mx.evil."],
        ("examp1e.com", "NS"): ["ns1.parked."],
        ("dev.example.com", "A"): ["1.2.3.5"],
    }

    def handler(request):
        if request.url.host == "crt.sh":
            return httpx.Response(
                200,
                json=[
                    {"name_value": "www.example.com", "not_before": "2020-01-01T00:00:00"},
                    {"name_value": "dev.example.com", "not_before": recent},
                ],
            )
        return httpx.Response(404)

    now = datetime.now(UTC)

    async def certs(host):
        return CertInfo(host, now + timedelta(days=10), "Let's Encrypt", [host])

    client = make_http(handler)
    result = await SCANNERS["domainwatch"].run(
        "example.com",
        {"http_client": client, "resolver": FakeResolver(zone), "cert_fetcher": certs},
    )
    await client.aclose()
    by = {(f.category, f.value): f for f in result.findings}
    assert by[("domain.lookalike", "example.net")].severity == "high"
    assert by[("domain.lookalike", "examp1e.com")].severity == "low"
    new = by[("domain.new_subdomain", "dev.example.com")]
    assert new.severity == "medium"
    assert ("domain.new_subdomain", "www.example.com") not in by
    certs_checked = {f.value for f in result.findings if f.category == "domain.certificate"}
    assert certs_checked == {"example.com", "www.example.com", "dev.example.com"}
    assert result.findings[0].severity == "high"

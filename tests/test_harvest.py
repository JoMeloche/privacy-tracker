import dns.exception
import dns.resolver
import httpx
import pytest

from pts.scanners import SCANNERS
from pts.scanners.harvest import (
    dmarc_emails,
    extract_emails,
    mail_posture,
    normalize_domain,
    parse_ct_names,
    soa_email,
)


def test_normalize_domain():
    assert normalize_domain("https://www.Example.com/path") == "example.com"
    assert normalize_domain("sub.example.co.uk.") == "sub.example.co.uk"
    for bad in ("", "localhost", "exa mple.com", "-x.com"):
        with pytest.raises(ValueError):
            normalize_domain(bad)


def test_parse_ct_names():
    names = parse_ct_names(
        ["*.example.com\nmail.example.com", "evil-example.com", "A.Example.com.", "x.other.com"],
        "example.com",
    )
    assert names == {"example.com", "mail.example.com", "a.example.com"}


def test_dns_email_helpers():
    assert (
        soa_email("ns1.example.com. host\\.master.example.com. 1 2 3 4 5")
        == "host.master@example.com"
    )
    assert (
        soa_email("ns1.example.com. hostmaster.example.com. 1 2 3 4 5") == "hostmaster@example.com"
    )
    assert dmarc_emails(
        "v=DMARC1; p=none; rua=mailto:a@x.com,mailto:b@y.com!10m; ruf=mailto:c@x.com"
    ) == ["a@x.com", "b@y.com", "c@x.com"]


def test_extract_emails():
    text = (
        'Mail <a href="mailto:Info@Example.com">us</a>, jane [at] example [dot] com, '
        "logo@2x.png, a&#64;b.org"
    )
    assert extract_emails(text) == {"info@example.com", "jane@example.com", "a@b.org"}


def test_mail_posture():
    titles = {f.title for f in mail_posture("x.com", [], [], True)}
    assert titles == {"No SPF record", "No DMARC record"}
    titles = {f.title for f in mail_posture("x.com", ["v=spf1 +all"], ["v=DMARC1; p=none"], True)}
    assert titles == {"Permissive SPF policy", "DMARC policy is 'none'"}
    assert mail_posture("x.com", ["v=spf1 -all"], ["v=DMARC1; p=reject"], True) == []


class FakeRR:
    def __init__(self, text):
        self.text = text
        self.strings = [text.encode()]

    def to_text(self):
        return self.text


class FakeResolver:
    def __init__(self, zone):
        self.zone = zone

    async def resolve(self, name, rtype):
        try:
            return [FakeRR(v) for v in self.zone[(name, rtype)]]
        except KeyError:
            raise dns.resolver.NoAnswer from None


async def test_harvest_end_to_end(make_http):
    zone = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "MX"): ["10 mail.example.com."],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("example.com", "SOA"): ["ns.example.com. hostmaster.example.com. 1 2 3 4 5"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        ("www.example.com", "A"): ["93.184.216.34"],
    }

    def handler(request: httpx.Request):
        if request.url.host == "crt.sh":
            return httpx.Response(
                200,
                json=[
                    {
                        "name_value": "www.example.com\n*.dev.example.com",
                        "common_name": "example.com",
                    }
                ],
            )
        if request.url.host == "example.com" and request.url.path == "/contact":
            return httpx.Response(
                200,
                text="Write to press@example.com or someone@gmail.com",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404)

    client = make_http(handler)
    result = await SCANNERS["harvest"].run(
        "https://www.example.com", {"http_client": client, "resolver": FakeResolver(zone)}
    )
    await client.aclose()

    assert result.target == "example.com"
    subs = {f.value: f for f in result.findings if f.category == "subdomain"}
    assert set(subs) == {"www.example.com", "dev.example.com"}
    assert subs["www.example.com"].raw["addresses"] == ["93.184.216.34"]
    assert subs["dev.example.com"].raw["addresses"] == []
    emails = [f.value for f in result.findings if f.category == "email"]
    assert emails == ["dmarc@example.com", "hostmaster@example.com", "press@example.com"]
    assert not any(f.category == "dns.mail" for f in result.findings)
    assert any(f.title == "MX record" for f in result.findings)


async def test_harvest_ct_fallback_and_bad_target(make_http):
    def handler(request):
        if request.url.host == "crt.sh":
            return httpx.Response(502)
        if request.url.host == "api.certspotter.com":
            return httpx.Response(200, json=[{"dns_names": ["api.example.com"]}])
        return httpx.Response(404)

    client = make_http(handler)
    result = await SCANNERS["harvest"].run(
        "example.com",
        {
            "http_client": client,
            "resolver": FakeResolver({("example.com", "A"): ["1.2.3.4"]}),
            "emails": False,
        },
    )
    await client.aclose()
    assert [f.value for f in result.findings if f.category == "subdomain"] == ["api.example.com"]
    assert any(e.startswith("crt.sh") for e in result.errors)

    bad = await SCANNERS["harvest"].run("not a domain", {})
    assert bad.errors and not bad.findings


class TimeoutResolver(FakeResolver):
    async def resolve(self, name, rtype):
        if rtype in ("TXT", "MX"):
            raise dns.exception.Timeout
        return await super().resolve(name, rtype)


async def test_dns_failure_does_not_report_missing_spf(make_http):
    import dns.exception  # noqa: F401

    client = make_http(lambda r: httpx.Response(404))
    result = await SCANNERS["harvest"].run(
        "example.com",
        {
            "http_client": client,
            "resolver": TimeoutResolver({("example.com", "A"): ["1.2.3.4"]}),
            "subdomains": False,
            "emails": False,
        },
    )
    await client.aclose()
    assert not any(f.category == "dns.mail" for f in result.findings)
    assert any("DNS lookup failed" in e for e in result.errors)

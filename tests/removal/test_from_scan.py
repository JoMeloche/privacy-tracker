"""Building removal campaigns from scan results."""

import re
from datetime import UTC, datetime

import pytest

from pts.removal.catalog import builtin_catalog, site_broker_id
from pts.removal.from_scan import build_plan, parse_address, split_name

FINDINGS = [
    {
        "category": "people.listing",
        "title": "People-search listing shows address",
        "value": "https://www.spokeo.com/Jane-Doe/Texas/p42",
        "raw": {"broker_id": "spokeo", "exposed": ["address"]},
    },
    {  # catalog broker matched by URL even without broker_id
        "category": "people.listing",
        "title": "People-search listing shows your name",
        "value": "https://radaris.com/p/Jane/Doe/",
        "raw": {"broker_id": None, "exposed": []},
    },
    {  # people-search site that isn't in the catalog
        "category": "people.listing",
        "title": "People-search listing shows phone",
        "value": "https://www.nuwber.com/person/abc",
        "raw": {"broker_id": None, "exposed": ["phone"]},
    },
    {
        "category": "account",
        "title": "Account on GitHub",
        "value": "https://github.com/janedoe",
        "raw": {"site": "GitHub", "username": "janedoe"},
    },
    {
        "category": "account",
        "title": "Account on Reddit (guessed from the name, may be someone else)",
        "value": "https://www.reddit.com/user/jdoe",
        "raw": {"site": "Reddit", "username": "jdoe"},
    },
    {
        "category": "breach",
        "title": "In data breach: Canva",
        "value": "Canva",
        "raw": {"domain": "canva.com", "data_exposed": ["Email addresses", "Passwords"]},
    },
    {"category": "breach", "title": "In data breach: X", "value": "X", "raw": {"domain": ""}},
    {"category": "people.mention", "title": "Web page", "value": "https://blog.example/x"},
    {
        "category": "summary",
        "title": "Scanned",
        "value": "",
        "raw": {
            "inputs": {
                "emails": ["jane@example.org"],
                "usernames": ["janedoe"],
                "names": ["Jane Q Doe"],
                "domains": [],
                "addresses": ["1 Main St, Austin, TX 78701"],
                "phones": ["512-555-0100"],
            }
        },
    },
]


def test_build_plan():
    plan = build_plan("everything", "Jane", {"findings": FINDINGS}, builtin_catalog())
    by = {i.broker_id: i for i in plan.items}
    assert by["spokeo"].kind == "broker" and by["spokeo"].urls == [FINDINGS[0]["value"]]
    assert by["radaris"].kind == "broker"
    assert by[site_broker_id("site", "nuwber.com")].kind == "site"
    assert by["account-github_com"].checked and by["account-github_com"].label == "GitHub"
    assert not by["account-reddit_com"].checked  # guessed from the name
    assert by["breach-canva_com"].kind == "breach" and "Passwords" in by["breach-canva_com"].reason
    assert len(plan.items) == 6  # mention and domain-less breach skipped
    assert [i.kind for i in plan.items][:2] == ["broker", "broker"]
    p = plan.profile
    assert (p["first_name"], p["middle_name"], p["last_name"]) == ("Jane", "Q", "Doe")
    assert p["emails"] == "jane@example.org" and p["phones"] == "512-555-0100"
    assert p["aliases"] == "janedoe"
    assert (p["street"], p["city"], p["state"], p["postal_code"], p["country"]) == (
        "1 Main St",
        "Austin",
        "TX",
        "78701",
        "US",
    )


def test_plan_from_single_email_scan():
    plan = build_plan("email", "a@b.org", {"findings": [FINDINGS[5]]}, builtin_catalog())
    assert plan.profile["emails"] == "a@b.org" and plan.profile["first_name"] == ""
    assert [i.broker_id for i in plan.items] == ["breach-canva_com"]


@pytest.mark.parametrize(
    "text,expected",
    [
        ("123 Main St, Apt 4, Montreal QC H2X 1Y4", ("123 Main St, Apt 4", "Montreal", "QC", "CA")),
        ("55 Rue X, Laval, Quebec", ("55 Rue X", "Laval", "QC", "CA")),
        ("10 Elm Rd, Springfield, IL 62701, USA", ("10 Elm Rd", "Springfield", "IL", "US")),
        ("10 Downing St", ("10 Downing St", "", "", "")),
    ],
)
def test_parse_address(text, expected):
    a = parse_address(text)
    assert (a["street"], a["city"], a["state"], a["country"]) == expected


def test_split_name():
    assert split_name("Jo") == ("Jo", "", "")
    assert split_name("Jo Anne Meloche") == ("Jo", "Anne", "Meloche")


def test_site_brokers_resolve(catalog):
    b = catalog.get("site-nuwber_com")
    assert b.name == "nuwber.com" and b.methods[0].type == "manual"
    with pytest.raises(KeyError):
        catalog.get("nope-x")


async def test_site_requests_become_tasks_with_the_listing_url(
    session, settings, catalog, clock, user, profile
):
    from sqlalchemy import select

    from pts.removal.models import ManualTask
    from pts.removal.service import RemovalService

    from .conftest import FakeForms, FakeMailer

    svc = RemovalService(session, settings, catalog, FakeMailer(), FakeForms(), clock=clock)
    p = profile.model_copy(
        update={"profile_urls": {"site-nuwber_com": ["https://www.nuwber.com/person/abc"]}}
    )
    camp = await svc.create_campaign(user.id, "x", p, ["site-nuwber_com", "breach-canva_com"])
    await session.commit()
    await svc.run_campaign(camp.id)
    tasks = {t.title: t for t in (await session.execute(select(ManualTask))).scalars()}
    assert tasks["Ask nuwber.com to remove your listing"].url == "https://www.nuwber.com/person/abc"
    assert tasks["Ask canva.com to delete your data (breached service)"].url == "https://canva.com/"


# ---------------------------------------------------------------- end to end


class FakeScanner:
    name = "fakeeverything"
    title = "Fake"
    description = ""
    target_kind = "mixed"

    async def run(self, target, options):
        from pts.scanners.base import Finding, ScanResult

        now = datetime.now(UTC)
        return ScanResult(
            scanner=self.name,
            target=target,
            started_at=now,
            finished_at=now,
            findings=[Finding(**{"severity": "medium", **f}) for f in FINDINGS],
        )


def csrf_from(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(client):
    page = client.get("/login")
    return client.post(
        "/login",
        data={
            "email": "admin@example.com",
            "password": "correct horse battery",
            "csrf": csrf_from(page.text),
            "next": "/",
        },
        follow_redirects=False,
    )


def test_request_removal_from_scan_page(make_client, run_jobs_inline, monkeypatch, tmp_path):
    from pts.removal.config import get_settings as removal_settings
    from pts.removal.forms import FormEngine, FormOutcome, FormResult
    from pts.scanners.base import SCANNERS

    monkeypatch.setitem(SCANNERS, "fakeeverything", FakeScanner())
    form_calls = []

    async def fake_submit(self, broker, method, profile, **kw):  # never open real broker sites
        form_calls.append((broker.id, profile.value("profile_url", broker.id)))
        return FormResult(FormOutcome.dry_run, "dry run", {})

    monkeypatch.setattr(FormEngine, "submit", fake_submit)
    monkeypatch.setenv("PTS_REMOVAL_DRY_RUN", "true")
    monkeypatch.setenv("PTS_REMOVAL_EVIDENCE_DIR", str(tmp_path / "ev"))
    removal_settings.cache_clear()
    client = make_client()
    login(client)
    r = client.post(
        "/api/scans", json={"scanner": "fakeeverything", "target": "Jane", "purpose": "self audit"}
    )
    job_id = r.json()["id"]

    scan_page = client.get(f"/scans/{job_id}").text
    assert f'href="/removal/from-scan/{job_id}"' in scan_page

    form = client.get(f"/removal/from-scan/{job_id}")
    assert form.status_code == 200
    html = form.text
    assert 'value="Jane"' in html and 'value="Austin"' in html and "jane@example.org" in html
    assert 'value="account-reddit_com" >' in html or 'value="account-reddit_com">' in html
    assert 'name="brokers" value="spokeo"' not in html  # already listed as found

    data = {
        "csrf": csrf_from(html),
        "name": "From scan",
        "first_name": "Jane",
        "last_name": "Doe",
        "emails": "jane@example.org",
        "city": "Austin",
        "state": "TX",
        # nuwber.com is not in the curated list but is in the f*ck_data_brokers list
        "items": ["spokeo", "fdb-ca-1042", "account-github_com", "breach-canva_com"],
        "brokers": ["whitepages"],
    }
    # must confirm authority first
    assert client.post(f"/removal/from-scan/{job_id}", data=data).status_code == 400
    done = client.post(
        f"/removal/from-scan/{job_id}", data={**data, "confirm": "1"}, follow_redirects=False
    )
    assert done.status_code == 303, done.text
    camp = client.get(done.headers["location"]).text
    for name in ("Spokeo", "Nuwber Inc", "github.com", "canva.com", "Whitepages"):
        assert name in camp
    assert "Radaris" not in camp  # unticked

    tasks = client.get("/removal/api/tasks").json()
    titles = {t["title"]: t for t in tasks}
    assert titles["Review your account on github.com"]["url"] == "https://github.com/janedoe"
    # Spokeo got the listing URL from the scan, so its form ran (dry run) instead of a task
    campaign = client.get("/removal/api/campaigns").json()[0]
    detail = client.get(f"/removal/api/campaigns/{campaign['id']}").json()
    spokeo = next(r for r in detail["requests"] if r["broker_id"] == "spokeo")
    assert spokeo["status"] == "dry_run"
    assert form_calls == [("spokeo", "https://www.spokeo.com/Jane-Doe/Texas/p42")]
    assert "removal.campaign_from_scan" in client.get("/admin/audit").text
    removal_settings.cache_clear()


def test_from_scan_is_owner_only(make_client, run_jobs_inline):
    client = make_client()
    login(client)
    assert client.get("/removal/from-scan/00000000-0000-0000-0000-000000000000").status_code == 404

import uuid

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from pts.auth.deps import current_user
from pts.models import User
from pts.removal import api
from pts.removal.catalog import builtin_catalog
from pts.removal.registry_import import import_registry

from .conftest import FakeForms, FakeMailer


@pytest.fixture
async def app(session, settings, catalog, clock):
    from pts.removal.service import RemovalService

    users = {
        "me": User(id=uuid.uuid4(), email="me@x.org"),
        "other": User(id=uuid.uuid4(), email="o@x.org"),
    }
    session.add_all(users.values())
    await session.commit()
    state = {"user": users["me"], "queued": []}
    svc = RemovalService(
        session,
        settings.model_copy(update={"dry_run": False}),
        catalog,
        FakeMailer(),
        FakeForms(),
        clock=clock,
    )

    async def enqueue(name, *args):
        state["queued"].append((name, args))
        await svc.run_campaign(uuid.UUID(args[0]))

    app = FastAPI()
    app.include_router(api.router, prefix="/removal")
    app.dependency_overrides[current_user] = lambda: state["user"]
    app.dependency_overrides[api.get_service] = lambda: svc
    app.dependency_overrides[api.get_enqueue] = lambda: enqueue
    return app, state, users


@pytest.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app[0]), base_url="http://t") as c:
        yield c


PROFILE = {
    "first_name": "Jane",
    "last_name": "Doe",
    "emails": ["jane@example.org"],
    "phones": ["555-0100"],
    "addresses": [{"city": "Austin", "state": "TX", "country": "US"}],
}


async def test_brokers_and_status(client):
    r = await client.get("/removal/api/brokers")
    assert r.status_code == 200 and any(b["id"] == "spokeo" for b in r.json())
    assert (await client.get("/removal/api/status")).json()["dry_run"] is True  # real env default


async def test_campaign_flow_and_tasks(client, app):
    _, state, users = app
    r = await client.post(
        "/removal/api/campaigns",
        json={"name": "Me", "profile": PROFILE, "broker_ids": ["spyfly", "whitepages", "spokeo"]},
    )
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    assert state["queued"] == [("run_removal_campaign", (cid,))]
    camp = (await client.get(f"/removal/api/campaigns/{cid}")).json()
    by = {x["broker_id"]: x for x in camp["requests"]}
    assert by["whitepages"]["status"] == "manual" and by["spokeo"]["status"] == "needs_info"
    assert (
        by["spyfly"]["status"] == "manual"
    )  # email route lacks street+DOB, so its web page is handed over
    tasks = (await client.get("/removal/api/tasks")).json()
    wp = next(t for t in tasks if t["broker_id"] == "whitepages")
    assert wp["values"] == {"phone": "555-0100"}  # profile_url unknown, phone filled in for pasting
    assert (
        await client.post(f"/removal/api/tasks/{wp['id']}", json={"outcome": "submitted"})
    ).status_code == 204
    detail = (await client.get(f"/removal/api/requests/{wp['request_id']}")).json()
    assert detail["status"] == "sent" and detail["events"]

    # Another user can't see or touch it.
    state["user"] = users["other"]
    assert (await client.get(f"/removal/api/campaigns/{cid}")).status_code == 404
    assert (await client.get("/removal/api/tasks")).json() == []
    assert (
        await client.post(f"/removal/api/tasks/{wp['id']}", json={"outcome": "dismissed"})
    ).status_code == 404
    assert (await client.get("/removal/api/campaigns")).json() == []


async def test_unknown_broker_422(client):
    r = await client.post(
        "/removal/api/campaigns", json={"name": "x", "profile": PROFILE, "broker_ids": ["nope"]}
    )
    assert r.status_code == 422


def test_registry_import():
    csv_text = (
        "\ufeffData Broker Name,Doing Business As (DBA),Email Address,"
        "Website URL,Physical Address\n"
        "Acme Data LLC,,privacy@acmedata.example,www.acmedata.example,1 Road\n"
        "Spokeo Inc,,privacy@spokeo.com,https://www.spokeo.com,x\n"  # already curated
        "No Email Co,,,nomail.example,x\n"
    )
    cat = import_registry(csv_text, builtin_catalog())
    assert [b.id for b in cat.brokers] == ["ca-acme-data-llc"]
    b = cat.brokers[0]
    assert (
        b.methods[0].email == "privacy@acmedata.example"
        and str(b.url) == "https://www.acmedata.example/"
    )


def test_registry_import_rejects_unknown_layout():
    with pytest.raises(ValueError):
        import_registry("a,b\n1,2\n")

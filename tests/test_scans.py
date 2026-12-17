from conftest import login


def test_scan_job_runs_and_is_audited(make_client, run_jobs_inline):
    client = make_client()
    login(client)
    assert any(s["name"] == "echo" for s in client.get("/api/scanners").json())

    r = client.post("/api/scans", json={"scanner": "echo", "target": "jo", "purpose": "self audit"})
    assert r.status_code == 201
    job = client.get(f"/api/scans/{r.json()['id']}").json()
    assert job["status"] == "succeeded"
    assert job["result"]["findings"][0]["value"] == "jo"

    audit = client.get("/admin/audit").text
    assert "scan.create" in audit and "self audit" in audit


def test_scan_requires_purpose(make_client, run_jobs_inline):
    client = make_client()
    login(client)
    r = client.post("/api/scans", json={"scanner": "echo", "target": "jo", "purpose": " "})
    assert r.status_code == 400


def test_users_cannot_see_each_others_scans(make_client, run_jobs_inline):
    import asyncio

    from pts.auth.passwords import hash_password
    from pts.db import sessionmaker
    from pts.models import User

    client = make_client()

    async def add_user():
        async with sessionmaker()() as s:
            s.add(User(email="bob@example.com", password_hash=hash_password("bob password 1")))
            await s.commit()

    asyncio.run(add_user())
    login(client)
    job_id = client.post(
        "/api/scans", json={"scanner": "echo", "target": "x", "purpose": "p"}
    ).json()["id"]
    client.cookies.clear()
    login(client, "bob@example.com", "bob password 1")
    assert client.get(f"/api/scans/{job_id}").status_code == 404
    assert client.get("/api/scans").json() == []

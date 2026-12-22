import pytest
from conftest import csrf_from, login

BOB = "bob@example.com"
CAROL = "carol@example.com"
PW = "bob's long password"


@pytest.fixture
def client(make_client, run_jobs_inline, monkeypatch):
    # "Scan everything" goes to the network; the echo scanner doesn't
    monkeypatch.setattr("pts.teams.pages.SUBJECT_SCANNER", "echo")
    c = make_client()
    for email in (BOB, CAROL):
        c.portal.call(_add_user, email)
    login(c)
    return c


async def _add_user(email):
    from pts.auth.passwords import hash_password
    from pts.db import sessionmaker
    from pts.models import User

    async with sessionmaker()() as session:
        session.add(
            User(email=email, display_name=email.split("@")[0], password_hash=hash_password(PW))
        )
        await session.commit()


def switch(client, email, password=PW):
    client.cookies.clear()
    assert login(client, email, password).status_code == 303


def csrf(client):
    return csrf_from(client.get("/teams/").text)


def make_workspace(client, name="Acme staff audit"):
    r = client.post(
        "/teams/",
        data={"csrf": csrf(client), "name": name, "purpose": "Yearly staff exposure review"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    return r.headers["location"].removeprefix("/teams/")


def add_person(client, ws, name="Alex Martin", consent="true", scan_now="true"):
    data = {
        "csrf": csrf(client),
        "name": name,
        "identifiers": "alexm\nalex@acme.test",
        "consent_note": "Signed form",
        "scan_now": scan_now,
    }
    if consent:
        data["consent"] = consent
    return client.post(f"/teams/{ws}/subjects", data=data, follow_redirects=False)


def test_create_workspace_add_person_and_scan(client):
    ws = make_workspace(client)
    assert add_person(client, ws, consent="").status_code == 400  # consent is required
    assert add_person(client, ws).status_code == 303

    data = client.get(f"/teams/api/workspaces/{ws}").json()
    assert data["role"] == "owner" and data["people"][0]["identifiers"] == [
        "alexm",
        "alex@acme.test",
    ]
    (scan,) = data["scans"]
    assert scan["status"] == "succeeded" and scan["subject_id"] == data["people"][0]["id"]
    page = client.get(f"/teams/{ws}").text
    assert "Alex Martin" in page and f"/teams/{ws}/scans/{scan['id']}" in page
    assert "Team workspaces" in client.get("/").text  # sidebar link

    audit = client.get("/admin/audit").text
    for action in ("workspace.create", "workspace.subject.add", "scan.create"):
        assert action in audit
    assert "Yearly staff exposure review" in audit  # workspace purpose is the scan purpose


def test_members_share_results_by_role(client):
    ws = make_workspace(client)
    add_person(client, ws)
    other = make_workspace(client, "Secret project")
    token = csrf(client)
    client.post(
        f"/teams/{ws}/members", data={"csrf": token, "email": "BOB@example.com", "role": "viewer"}
    )
    scan_id = client.get(f"/teams/api/workspaces/{ws}").json()["scans"][0]["id"]

    switch(client, BOB)
    assert [w["name"] for w in client.get("/teams/api/workspaces").json()] == ["Acme staff audit"]
    assert client.get(f"/teams/{other}").status_code == 404
    data = client.get(f"/teams/api/workspaces/{ws}").json()
    assert data["role"] == "viewer" and "members" not in data
    assert client.get(f"/teams/{ws}/scans/{scan_id}").status_code == 200
    assert client.get(f"/scans/{scan_id}").status_code == 404  # personal scan page stays private
    pdf = client.get(f"/teams/{ws}/scans/{scan_id}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    # viewers can't change anything
    assert add_person(client, ws).status_code == 403
    r = client.post(
        f"/teams/{ws}/members", data={"csrf": csrf(client), "email": CAROL, "role": "owner"}
    )
    assert r.status_code == 403
    page = client.get(f"/teams/{ws}").text
    assert "Add a person" not in page and "Members" not in page

    # an editor can scan people, but only share scans they ran themselves
    switch(client, "admin@example.com", "correct horse battery")
    client.post(f"/teams/{ws}/members", data={"csrf": csrf(client), "email": BOB, "role": "editor"})
    switch(client, BOB)
    assert add_person(client, ws, "Sam Lee").status_code == 303
    r = client.post(f"/teams/api/workspaces/{other}/scans", json={"job_id": scan_id})
    assert r.status_code == 404
    own = client.post(
        "/api/scans", json={"scanner": "echo", "target": "bob", "purpose": "test"}
    ).json()
    r = client.post(f"/teams/api/workspaces/{ws}/scans", json={"job_id": own["id"]})
    assert r.status_code == 201
    assert len(client.get(f"/teams/api/workspaces/{ws}").json()["scans"]) == 3


def test_member_added_before_first_sign_in(client):
    ws = make_workspace(client)
    client.post(f"/teams/{ws}/members", data={"csrf": csrf(client), "email": "new@example.com"})
    page = client.get(f"/teams/{ws}").text
    assert "new@example.com" in page and "not signed in yet" in page
    client.portal.call(_add_user, "new@example.com")
    switch(client, "new@example.com")
    assert client.get(f"/teams/{ws}").status_code == 200


def test_last_owner_cannot_leave(client):
    ws = make_workspace(client)
    (owner,) = client.get(f"/teams/api/workspaces/{ws}").json()["members"]
    r = client.post(f"/teams/{ws}/members/{owner['id']}/delete", data={"csrf": csrf(client)})
    assert r.status_code == 400
    r = client.post(
        f"/teams/api/workspaces/{ws}/members", json={"email": owner["email"], "role": "viewer"}
    )
    assert r.status_code == 400
    client.post(f"/teams/api/workspaces/{ws}/members", json={"email": BOB, "role": "owner"})
    r = client.post(
        f"/teams/{ws}/members/{owner['id']}/delete",
        data={"csrf": csrf(client)},
        follow_redirects=False,
    )
    assert r.status_code == 303


@pytest.mark.parametrize("fmt", ["pdf", "html", "csv", "json"])
def test_workspace_audit_report(client, fmt):
    ws = make_workspace(client)
    add_person(client, ws, "Alex Martin")
    add_person(client, ws, "Nobody Scanned", scan_now="")
    r = client.get(f"/teams/{ws}/report.{fmt}")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    assert "pts-audit-acme-staff-audit" in r.headers["content-disposition"]
    if fmt == "pdf":
        assert r.content.startswith(b"%PDF-") and r.headers["content-type"] == "application/pdf"
    elif fmt == "json":
        people = {p["name"]: p for p in r.json()["people"]}
        assert len(people["Alex Martin"]["scans"]) == 1 and people["Nobody Scanned"]["scans"] == []
    else:
        assert "alexm" in r.text
    assert "workspace.report" in client.get("/admin/audit").text


def test_report_keeps_latest_scan_unless_history(client):
    ws = make_workspace(client)
    add_person(client, ws)
    subject = client.get(f"/teams/api/workspaces/{ws}").json()["people"][0]["id"]
    client.post(f"/teams/api/workspaces/{ws}/people/{subject}/scan")
    assert len(client.get(f"/teams/{ws}/report.json").json()["results"]) == 1
    assert len(client.get(f"/teams/{ws}/report.json?history=true").json()["results"]) == 2


def test_remove_person_and_delete_workspace(client):
    ws = make_workspace(client)
    add_person(client, ws)
    data = client.get(f"/teams/api/workspaces/{ws}").json()
    subject, scan = data["people"][0]["id"], data["scans"][0]["id"]
    client.post(f"/teams/{ws}/subjects/{subject}/delete", data={"csrf": csrf(client)})
    data = client.get(f"/teams/api/workspaces/{ws}").json()
    assert data["people"] == [] and data["scans"][0]["subject_id"] is None

    r = client.post(f"/teams/{ws}/delete", data={"csrf": csrf(client), "confirm": "wrong"})
    assert r.status_code == 400
    r = client.post(
        f"/teams/{ws}/delete",
        data={"csrf": csrf(client), "confirm": "Acme staff audit"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert client.get(f"/teams/{ws}").status_code == 404
    assert client.get(f"/scans/{scan}").status_code == 200  # the scan itself stays


def test_forms_need_csrf(client):
    r = client.post("/teams/", data={"name": "x", "purpose": "y"})
    assert r.status_code == 400

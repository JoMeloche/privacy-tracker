import asyncio
import re
import time

from conftest import csrf_from, login

from pts.auth import totp


def _token(client, name="script", **extra):
    page = client.get("/account/")
    assert page.status_code == 200
    r = client.post(
        "/account/tokens",
        data={"csrf": csrf_from(page.text), "name": name, "expires": "90", **extra},
    )
    assert r.status_code == 200, r.text
    return re.search(r'class="token-new">(pts_[^<]+)<', r.text).group(1)


def test_totp_matches_rfc6238_vectors():
    # RFC 6238 appendix B, SHA-1 seed "12345678901234567890", last 6 digits
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(secret, 59 // 30) == "287082"
    assert totp.code_at(secret, 1111111109 // 30) == "081804"
    assert totp.code_at(secret, 2000000000 // 30) == "279037"
    now = 1111111109
    assert totp.verify(secret, "081804", now=now) == now // 30
    assert totp.verify(secret, "081 804", now=now + 30) == now // 30  # one step of drift
    assert totp.verify(secret, "081804", last_step=now // 30, now=now) is None  # no replay
    assert totp.verify(secret, "000000", now=now) is None


def test_api_token_signs_in_on_api_routes_only(make_client):
    client = make_client()
    login(client)
    token = _token(client)
    assert "admin@example.com" in client.get("/account/").text

    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/me", headers=auth).json()["email"] == "admin@example.com"
    assert client.get("/removal/api/status", headers=auth).status_code == 200
    # HTML pages never accept tokens
    r = client.get("/", headers=auth, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    bad = {"Authorization": "Bearer pts_nope"}
    assert client.get("/api/me", headers=bad).status_code == 401


def test_read_only_and_revoked_tokens(make_client, run_jobs_inline):
    client = make_client()
    login(client)
    ro = _token(client, "reader", read_only="true")
    full = _token(client, "writer")
    scan = {"scanner": "echo", "target": "jo", "purpose": "self audit"}

    client.cookies.clear()
    h_ro, h_full = {"Authorization": f"Bearer {ro}"}, {"Authorization": f"Bearer {full}"}
    assert client.get("/api/scans", headers=h_ro).status_code == 200
    assert client.post("/api/scans", json=scan, headers=h_ro).status_code == 403
    assert client.post("/api/scans", json=scan, headers=h_full).status_code == 201

    login(client)
    page = client.get("/account/").text
    assert "reader" in page and "Read-only" in page and full not in page  # shown only once
    token_id = re.search(r"/account/tokens/([0-9a-f-]+)/revoke", page).group(1)
    client.post(f"/account/tokens/{token_id}/revoke", data={"csrf": csrf_from(page)})
    client.cookies.clear()
    statuses = {client.get("/api/me", headers=h).status_code for h in (h_ro, h_full)}
    assert statuses == {200, 401}  # exactly one of the two was revoked (the newest is listed first)


def test_expired_token_is_refused(make_client):
    client = make_client()
    login(client)
    token = _token(client)

    from datetime import UTC, datetime, timedelta

    from pts.account.models import ApiToken
    from pts.db import sessionmaker

    async def expire():
        async with sessionmaker()() as s:
            from sqlalchemy import update

            await s.execute(update(ApiToken).values(expires_at=datetime.now(UTC) - timedelta(1)))
            await s.commit()

    asyncio.run(expire())
    client.cookies.clear()
    r = client.get("/api/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401 and "expired" in r.json()["detail"]


def _enable_2fa(client):
    page = client.get("/account/2fa/setup")
    assert page.status_code == 200 and "<svg" in page.text
    secret = re.search(r"<code>([A-Z2-7 ]+)</code>", page.text).group(1).replace(" ", "")
    bad = client.post("/account/2fa/enable", data={"csrf": csrf_from(page.text), "code": "000000"})
    assert bad.status_code == 400
    code = totp.code_at(secret, totp.current_step())
    r = client.post("/account/2fa/enable", data={"csrf": csrf_from(page.text), "code": code})
    assert r.status_code == 200 and "recovery codes" in r.text
    codes = re.findall(r"<li>([a-z2-9]{5}-[a-z2-9]{5})</li>", r.text)
    assert len(codes) == 10
    return secret, codes


def _second_step(client, code):
    page = client.get("/login/2fa")
    return client.post(
        "/login/2fa", data={"csrf": csrf_from(page.text), "code": code}, follow_redirects=False
    )


def test_two_factor_login(make_client, monkeypatch):
    client = make_client()
    login(client)
    secret, codes = _enable_2fa(client)
    assert "unused recovery code" in client.get("/account/").text

    client.cookies.clear()
    r = login(client)
    assert r.status_code == 303 and r.headers["location"] == "/login/2fa"
    assert client.get("/api/me").status_code == 401  # not signed in yet

    assert _second_step(client, "123456").status_code == 401
    # the code used to turn 2FA on can't be replayed; the next step's code works
    later = time.time() + 30
    monkeypatch.setattr(totp.time, "time", lambda: later)
    r = _second_step(client, totp.code_at(secret, totp.current_step()))
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert client.get("/api/me").json()["email"] == "admin@example.com"

    # recovery codes work once
    for expected in (303, 401):
        client.cookies.clear()
        login(client)
        assert _second_step(client, codes[0].upper()).status_code == expected


def test_two_factor_lockout_and_disable(make_client):
    client = make_client()
    login(client)
    secret, codes = _enable_2fa(client)

    client.cookies.clear()
    login(client)
    for _ in range(4):
        assert _second_step(client, "000000").status_code == 401
    r = _second_step(client, "000000")
    assert r.status_code == 303 and "Too+many" in r.headers["location"]
    assert client.get("/login/2fa", follow_redirects=False).status_code == 303

    login(client)
    _second_step(client, codes[1])
    page = client.get("/account/").text
    wrong = client.post(
        "/account/2fa/disable",
        data={"csrf": csrf_from(page), "password": "nope", "code": codes[2]},
    )
    assert wrong.status_code == 400 and "still on" in wrong.text
    r = client.post(
        "/account/2fa/disable",
        data={"csrf": csrf_from(page), "password": "correct horse battery", "code": codes[2]},
    )
    assert "Two-factor login is off" in r.text
    client.cookies.clear()
    assert login(client).headers["location"] == "/"
    assert "2fa.enable" in client.get("/admin/audit").text


def test_sso_and_local_users_have_no_2fa(make_client):
    client = make_client(PTS_MODE="local", PTS_SECRET_KEY="change-me")
    page = client.get("/account/").text
    assert "Local mode has no sign-in" in page
    assert client.get("/account/2fa/setup").status_code == 400

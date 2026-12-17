import base64
import hashlib
from urllib.parse import parse_qs, urlparse

from conftest import csrf_from, login

VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=")
CHALLENGE = CHALLENGE.decode()


def password_token(client, password="correct horse battery"):
    return client.post(
        "/api/auth/token",
        json={"email": "Admin@Example.com", "password": password, "device_name": "Pixel"},
    )


def test_auth_config_is_public(make_client):
    cfg = make_client().get("/api/auth/config").json()
    assert cfg["mode"] == "server" and cfg["password_login"] is True and cfg["sso"] is False


def test_password_token_and_bearer_api(make_client):
    client = make_client()
    assert password_token(client, "wrong").status_code == 401
    r = password_token(client)
    assert r.status_code == 200, r.text
    token = r.json()["token"]
    assert token.startswith("pts_") and r.json()["user"]["role"] == "admin"

    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/me", headers=auth).json()["email"] == "admin@example.com"
    assert client.get("/removal/api/status", headers=auth).status_code == 200
    assert client.get("/api/me", headers={"Authorization": "Bearer pts_nope"}).status_code == 401

    assert client.post("/api/auth/logout", headers=auth).status_code == 204
    assert client.get("/api/me", headers=auth).status_code == 401


def test_password_token_respects_disabled_login(make_client):
    client = make_client(PTS_LOCAL_LOGIN_ENABLED="false")
    assert password_token(client).status_code == 403


def test_expired_token_is_rejected(make_client):
    client = make_client(PTS_API_TOKEN_DAYS="0")
    token = password_token(client).json()["token"]
    assert client.get("/api/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_bearer_scan_and_upload(make_client, run_jobs_inline):
    client = make_client()
    auth = {"Authorization": f"Bearer {password_token(client).json()['token']}"}
    client.cookies.clear()
    r = client.post(
        "/api/scans",
        json={"scanner": "echo", "target": "jo", "purpose": "own audit"},
        headers=auth,
    )
    assert r.status_code == 201, r.text
    assert client.get(f"/api/scans/{r.json()['id']}", headers=auth).json()["status"] == "succeeded"

    r = client.post(
        "/api/scans/upload",
        files={"file": ("photo.jpg", b"not really a jpeg", "image/jpeg")},
        data={"purpose": "check my photo"},
        headers=auth,
    )
    assert r.status_code == 201, r.text
    assert r.json()["label"] == "photo.jpg"
    no_purpose = client.post(
        "/api/scans/upload", files={"file": ("a.jpg", b"x", "image/jpeg")}, headers=auth
    )
    assert no_purpose.status_code == 400


def authorize_url(**overrides):
    params = {"redirect_uri": "ptscanner://auth", "code_challenge": CHALLENGE, "state": "s1"}
    params.update(overrides)
    return "/auth/mobile/authorize?" + "&".join(f"{k}={v}" for k, v in params.items())


def browser_code(client):
    page = client.get(authorize_url())
    assert page.status_code == 200 and "Connect the mobile app" in page.text
    r = client.post(
        "/auth/mobile/authorize",
        data={
            "csrf": csrf_from(page.text),
            "redirect_uri": "ptscanner://auth",
            "code_challenge": CHALLENGE,
            "state": "s1",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    loc = urlparse(r.headers["location"])
    assert loc.scheme == "ptscanner"
    qs = parse_qs(loc.query)
    assert qs["state"] == ["s1"]
    return qs["code"][0]


def test_browser_sign_in_hands_code_to_app(make_client):
    client = make_client()
    r = client.get(authorize_url(), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login?next=")
    login(client)
    code = browser_code(client)

    client.cookies.clear()  # the app has no browser cookies
    bad = client.post("/api/auth/mobile/exchange", json={"code": code, "code_verifier": "x" * 64})
    assert bad.status_code == 400
    # A failed attempt burns the code.
    again = client.post("/api/auth/mobile/exchange", json={"code": code, "code_verifier": VERIFIER})
    assert again.status_code == 400

    login(client)
    code = browser_code(client)
    client.cookies.clear()
    r = client.post("/api/auth/mobile/exchange", json={"code": code, "code_verifier": VERIFIER})
    assert r.status_code == 200, r.text
    token = r.json()["token"]
    assert client.get("/api/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    # One use only.
    r = client.post("/api/auth/mobile/exchange", json={"code": code, "code_verifier": VERIFIER})
    assert r.status_code == 400


def test_authorize_rejects_unknown_app_links(make_client):
    client = make_client()
    login(client)
    assert client.get(authorize_url(redirect_uri="https://evil.example/cb")).status_code == 400
    assert client.get(authorize_url(code_challenge="short")).status_code == 400

from conftest import csrf_from, login


def test_pages_require_login(make_client):
    client = make_client()
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/"
    assert client.get("/api/me").status_code == 401


def test_password_login_and_logout(make_client):
    client = make_client()
    assert login(client, password="wrong").status_code == 401
    r = login(client)
    assert r.status_code == 303
    assert client.get("/api/me").json()["role"] == "admin"
    page = client.get("/")
    client.post("/logout", data={"csrf": csrf_from(page.text)})
    assert client.get("/api/me").status_code == 401


def test_login_rejects_missing_csrf(make_client):
    client = make_client()
    client.get("/login")
    r = client.post("/login", data={"email": "admin@example.com", "password": "x"})
    assert r.status_code == 400


def test_open_redirect_blocked(make_client):
    client = make_client()
    page = client.get("/login")
    r = client.post(
        "/login",
        data={
            "email": "admin@example.com",
            "password": "correct horse battery",
            "csrf": csrf_from(page.text),
            "next": "//evil.example",
        },
        follow_redirects=False,
    )
    assert r.headers["location"] == "/"


def test_local_mode_needs_no_login(make_client):
    client = make_client(PTS_MODE="local", PTS_SECRET_KEY="change-me")
    me = client.get("/api/me").json()
    assert me["email"] == "local@localhost" and me["role"] == "admin"


def test_oidc_callback_creates_user_and_maps_admin_group(make_client, monkeypatch):
    client = make_client(
        PTS_OIDC_ISSUER="https://auth.example.com/application/o/pts/",
        PTS_OIDC_CLIENT_ID="pts",
        PTS_OIDC_CLIENT_SECRET="s",
    )
    from pts.auth.oidc import oauth

    claims = {"sub": "abc123", "email": "Jo@Example.com", "name": "Jo", "groups": ["pts-admins"]}

    async def fake_token(request):
        return {"userinfo": claims}

    monkeypatch.setattr(oauth.oidc, "authorize_access_token", fake_token)
    assert "Sign in with Authentik" in client.get("/login").text

    r = client.get("/auth/oidc/callback", follow_redirects=False)
    assert r.status_code == 303, r.text
    assert r.headers["location"] == "/", r.headers["location"]
    me = client.get("/api/me").json()
    assert me == {**me, "email": "jo@example.com", "name": "Jo", "role": "admin"}

    # Removing the group in the IdP removes the admin role at next sign-in.
    claims["groups"] = []
    client.get("/auth/oidc/callback", follow_redirects=False)
    assert client.get("/api/me").json()["role"] == "user"
    assert client.get("/admin/users").status_code == 403


def test_server_refuses_default_secret(make_client):
    import pytest

    with pytest.raises(RuntimeError):
        make_client(PTS_SECRET_KEY="change-me")

"""Runs the real headless browser against local pages only."""

import shutil
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest

from pts.removal.catalog import Broker, Field_
from pts.removal.forms import FormEngine, FormOutcome, classify_input

FIXTURES = Path(__file__).parent / "fixtures"
CHROME = (
    shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
)


def browser_available() -> bool:
    if CHROME:
        return True
    try:
        from playwright._impl._driver import compute_driver_executable  # noqa: F401

        return any(Path.home().joinpath(".cache/ms-playwright").glob("chromium*"))
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not browser_available(), reason="no Chromium available")


@pytest.fixture(scope="module")
def site():
    posts = []

    class H(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(FIXTURES), **kw)

        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            posts.append({k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()})
            body = b"<html><body>Success! Check your email to confirm your opt-out.</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", posts
    srv.shutdown()


def broker(
    base, page, required=("first_name", "last_name", "email", "profile_url", "state"), **method
):
    return Broker(
        id="local",
        name="Local",
        url=base,
        methods=[
            {
                "type": "web_form",
                "url": f"{base}/{page}",
                "required_fields": list(required),
                **method,
            }
        ],
    )


@pytest.fixture
def engine(settings):
    return FormEngine(settings.model_copy(update={"browser_executable": CHROME}))


@pytest.fixture
def prof(profile):
    return profile.model_copy(update={"profile_urls": {"local": ["https://local.example/p/1"]}})


def test_classify_input():
    assert classify_input("contact Email address", "text") is Field_.email
    assert classify_input("fn First name", "text") is Field_.first_name
    assert classify_input("Paste the URL of your profile", "text") is Field_.profile_url
    assert classify_input("Your name", "text") is Field_.full_name
    assert classify_input("whatever", "tel") is Field_.phone


async def test_dry_run_fills_but_does_not_submit(site, engine, prof):
    base, posts = site
    b = broker(base, "simple.html")
    before = len(posts)
    res = await engine.submit(b, b.methods[0], prof, dry_run=True)
    assert res.outcome is FormOutcome.dry_run, res.reason
    assert res.filled == {
        "first_name": "Jane",
        "last_name": "Doe",
        "email": "jane@example.org",
        "profile_url": "https://local.example/p/1",
        "state": "CA",
    }
    assert len(posts) == before
    assert all(Path(p).exists() for p in res.evidence)


async def test_submit_live_against_local_page(site, engine, prof):
    base, posts = site
    b = broker(base, "simple.html")
    res = await engine.submit(b, b.methods[0], prof, dry_run=False)
    assert res.outcome is FormOutcome.submitted and res.confirmed, res.reason
    sent = posts[-1]
    assert sent["fn"] == "Jane" and sent["contact"] == "jane@example.org" and sent["st"] == "CA"
    assert sent["agree"] == "on" and "newsletter" not in sent and sent["csrf"] == "tok"


async def test_explicit_steps(site, engine, prof):
    base, posts = site
    b = broker(
        base,
        "simple.html",
        required=["email"],
        steps=[
            {"action": "fill", "selector": "#fn", "value": "{first_name}"},
            {"action": "fill", "selector": "#ln", "value": "{last_name}"},
            {"action": "fill", "selector": "input[name=contact]", "value": "{email}"},
            {"action": "fill", "selector": "input[name=listing]", "value": "{profile_url}"},
            {"action": "select", "selector": "#st", "value": "{state}"},
            {"action": "check", "selector": "input[name=agree]"},
            {"action": "click", "selector": "button[type=submit]"},
        ],
    )
    res = await engine.submit(b, b.methods[0], prof, dry_run=False)
    assert res.outcome is FormOutcome.submitted, res.reason
    assert posts[-1]["ln"] == "Doe"


async def test_captcha_becomes_manual(site, engine, prof):
    base, _ = site
    b = broker(base, "captcha.html", required=["email"])
    res = await engine.submit(b, b.methods[0], prof, dry_run=False)
    assert res.outcome is FormOutcome.manual and "captcha" in res.reason


async def test_unknown_required_field_becomes_manual(site, engine, prof):
    base, _ = site
    b = broker(base, "unknown.html", required=["email"])
    res = await engine.submit(b, b.methods[0], prof, dry_run=False)
    assert res.outcome is FormOutcome.manual and "maiden" in res.reason


async def test_search_flow_becomes_manual(site, engine, prof):
    base, _ = site
    b = broker(base, "search.html", required=["email"])
    res = await engine.submit(b, b.methods[0], prof, dry_run=False)
    assert res.outcome is FormOutcome.manual


async def test_missing_profile_field_skips_browser(engine, profile):
    b = broker("https://never.example", "x.html", required=["profile_url"])
    res = await engine.submit(b, b.methods[0], profile, dry_run=False)
    assert res.outcome is FormOutcome.manual and "profile_url" in res.reason


async def test_unreachable_site_becomes_manual(engine, prof):
    b = broker("http://127.0.0.1:9", "x.html", required=["email"])
    res = await engine.submit(b, b.methods[0], prof, dry_run=False)
    assert res.outcome is FormOutcome.manual and "browser automation failed" in res.reason


async def test_missing_browser_becomes_manual(settings, prof, tmp_path):
    engine = FormEngine(settings.model_copy(update={"browser_executable": str(tmp_path / "nope")}))
    b = broker("http://127.0.0.1:9", "x.html", required=["email"])
    res = await engine.submit(b, b.methods[0], prof, dry_run=True)
    assert res.outcome is FormOutcome.manual and "browser unavailable" in res.reason

import httpx
import pytest

from pts.search import SearchUnavailable, engine_order, web_search
from pts.search.engines import parse_duckduckgo_html

DDG_PAGE = """
<div class="result"><h2><a rel="nofollow" class="result__a"
  href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.spokeo.com%2FJo-Meloche&amp;rut=x"
  >Jo <b>Meloche</b></a></h2>
  <a class="result__snippet" href="#">Lives at <b>123 Rue Main</b></a></div>
<div class="result"><a rel="nofollow" class="result__a" href="https://duckduckgo.com/y.js?ad=1">Ad</a></div>
<div class="result"><a rel="nofollow" class="result__a" href="https://example.com/x">Plain</a></div>
"""


def test_parse_duckduckgo_html():
    got = parse_duckduckgo_html(DDG_PAGE)
    assert got[0] == {"url": "https://www.spokeo.com/Jo-Meloche", "title": "Jo Meloche",
                      "description": "Lives at 123 Rue Main"}  # fmt: skip
    assert [r["url"] for r in got] == ["https://www.spokeo.com/Jo-Meloche", "https://example.com/x"]
    with pytest.raises(SearchUnavailable):
        parse_duckduckgo_html('<div class="anomaly-modal">')


def test_default_engine_order():
    assert engine_order({}) == ["searxng", "brave", "duckduckgo"]


async def test_searxng_first_then_fallback(make_http):
    calls = []

    def handler(request: httpx.Request):
        calls.append(request.url.host)
        if request.url.host == "sx.test":
            assert request.url.params["format"] == "json"
            return httpx.Response(
                200, json={"results": [], "unresponsive_engines": [["bing", "x"]]}
            )
        if request.url.host == "html.duckduckgo.com":
            return httpx.Response(200, text=DDG_PAGE)
        return httpx.Response(500)

    client = make_http(handler)
    results, engine = await web_search(client, "q", {"searxng_url": "http://sx.test/"})
    assert engine == "duckduckgo" and results[0]["url"] == "https://www.spokeo.com/Jo-Meloche"
    assert calls == ["sx.test", "html.duckduckgo.com"]  # brave skipped: no key

    def ok(request):
        return httpx.Response(
            200,
            json={
                "results": [{"url": "https://a.test/", "title": "<b>A</b>", "content": "x &amp; y"}]
            },
        )

    client2 = make_http(ok)
    results, engine = await web_search(client2, "q", {"searxng_url": "http://sx.test"})
    assert engine == "searxng" and results == [{"url": "https://a.test/", "title": "A",
                                                "description": "x & y"}]  # fmt: skip
    await client.aclose()
    await client2.aclose()


async def test_searxng_not_installed_is_skipped(make_http, monkeypatch, tmp_path):
    monkeypatch.setenv("PTS_DATA_DIR", str(tmp_path))
    from pts.config import get_settings

    get_settings.cache_clear()
    import pts.search.embedded as emb

    monkeypatch.setattr(emb, "DOCKER_PREFIX", tmp_path / "nope")
    client = make_http(lambda r: httpx.Response(202))  # DuckDuckGo captcha
    with pytest.raises(SearchUnavailable) as exc:
        await web_search(client, "q", {"search_engines": "searxng,duckduckgo"})
    await client.aclose()
    get_settings.cache_clear()
    assert "pts setup-search" in str(exc.value) and "captcha" in str(exc.value)


def test_embedded_settings_are_valid_yaml():
    import yaml

    from pts.search.embedded import WEB_ENGINES, render_settings

    cfg = yaml.safe_load(render_settings(1234, "s3cret"))
    assert cfg["server"]["bind_address"] == "127.0.0.1" and cfg["server"]["port"] == 1234
    assert cfg["server"]["secret_key"] == "s3cret" and cfg["server"]["limiter"] is False
    assert cfg["use_default_settings"]["engines"]["keep_only"] == list(WEB_ENGINES)
    assert cfg["plugins"] == {} and "json" in cfg["search"]["formats"]
    assert [e["name"] for e in cfg["engines"]] == list(WEB_ENGINES)


FAKE_WEBAPP = """
import os, time
from http.server import BaseHTTPRequestHandler, HTTPServer
assert os.environ["TMPDIR"].endswith("tmp")
time.sleep(float(os.environ.get("FAKE_DELAY", "0")))
if os.environ.get("FAKE_CRASH"):
    print("boom: cannot start"); raise SystemExit(1)
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", int(os.environ["SEARXNG_PORT"])), H).serve_forever()
"""


def _fake_searxng(tmp_path, monkeypatch, **env):
    import sys

    import pts.search.embedded as emb
    from pts.config import get_settings

    pkg = tmp_path / "fake" / "searx"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "webapp.py").write_text(FAKE_WEBAPP)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "fake"))
    monkeypatch.setenv("PTS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PTS_SEARXNG_PYTHON", sys.executable)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    return emb.EmbeddedSearxng()


async def test_embedded_slow_start_is_not_killed(tmp_path, monkeypatch):
    import asyncio

    from pts.config import get_settings

    sx = _fake_searxng(tmp_path, monkeypatch, FAKE_DELAY="1.5", PTS_SEARXNG_START_TIMEOUT="0.3")
    try:
        with pytest.raises(RuntimeError, match="still starting"):
            await sx.url()
        proc = sx._proc
        assert proc is not None and proc.poll() is None  # kept running
        await asyncio.sleep(1.6)
        url = await sx.url()
        assert url and url.startswith("http://127.0.0.1:") and sx._proc is proc
        assert (tmp_path / "data" / "searxng" / "settings.yml").exists()
    finally:
        sx.stop()
        get_settings.cache_clear()


async def test_embedded_crash_reports_log(tmp_path, monkeypatch):
    from pts.config import get_settings

    sx = _fake_searxng(tmp_path, monkeypatch, FAKE_CRASH="1")
    try:
        with pytest.raises(RuntimeError, match="boom: cannot start"):
            await sx.url()
    finally:
        sx.stop()
        get_settings.cache_clear()

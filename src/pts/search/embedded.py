"""SearXNG bundled inside the app: no second container, no API key.

SearXNG (AGPL-3.0, https://github.com/searxng/searxng) is installed unmodified into
its own virtualenv (``pts setup-search``; the Docker image does this at build time)
because its pinned dependencies would clash with the app's. The process that runs
scans starts it on demand as a child process listening on 127.0.0.1 only, and stops
it when that process exits.
"""

from __future__ import annotations

import asyncio
import atexit
import os
import secrets
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

# Pinned SearXNG release (commit on master). Bump deliberately: test a scan afterwards.
SEARXNG_COMMIT = "8394d4f5bd83c6ef9487d03c2eace3f5b71047f7"
SEARXNG_VERSION = "2026.12.16"  # commit date of SEARXNG_COMMIT
SEARXNG_TARBALL = f"https://codeload.github.com/searxng/searxng/tar.gz/{SEARXNG_COMMIT}"
DOCKER_PREFIX = Path("/opt/searxng")

# Only plain web-search engines are loaded. Many of SearXNG's ~250 default engines and
# plugins download data when they start (icon sets, tracker lists, radio station DNS);
# on a slow or filtered network that kept the bundled instance from starting in time.
WEB_ENGINES = ("duckduckgo", "bing", "brave", "mojeek", "startpage", "qwant", "google")

SETTINGS_TEMPLATE = """\
# Written by Privacy Trace Scanner. Edit PTS_* settings instead; this file is rewritten.
use_default_settings:
  engines:
    keep_only: [{engines}]
general:
  instance_name: "pts-search"
  enable_metrics: false
server:
  bind_address: "127.0.0.1"
  port: {port}
  secret_key: "{secret}"
  limiter: false
  public_instance: false
  image_proxy: false
search:
  formats: [html, json]
  safe_search: 0
  autocomplete: ""
plugins: {{}}
engines:
{engine_overrides}
"""


def render_settings(port: int, secret: str) -> str:
    overrides = "\n".join(f"  - name: {e}\n    disabled: false" for e in WEB_ENGINES)
    return SETTINGS_TEMPLATE.format(
        port=port, secret=secret, engines=", ".join(WEB_ENGINES), engine_overrides=overrides
    )


def _settings():
    from pts.config import get_settings

    return get_settings()


def venv_python(prefix: Path) -> Path:
    return prefix / "Scripts" / "python.exe" if os.name == "nt" else prefix / "bin" / "python"


def default_prefix() -> Path:
    if venv_python(DOCKER_PREFIX).exists():
        return DOCKER_PREFIX
    return Path(_settings().data_dir).expanduser().resolve() / "searxng-venv"


def searxng_python() -> Path | None:
    configured = _settings().searxng_python
    candidates = [Path(configured)] if configured else []
    candidates.append(venv_python(default_prefix()))
    for c in candidates:
        if c.exists():
            return c
    return None


# talk to the local instance directly, even when HTTP(S)_PROXY is set for the container
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class EmbeddedSearxng:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._url: str | None = None
        self._ready = False
        self._log_path: Path | None = None

    def _healthy(self, url: str) -> bool:
        try:
            with _NO_PROXY.open(f"{url}/healthz", timeout=2) as r:
                return r.status == 200
        except OSError:
            return False

    def _log_tail(self, lines: int = 6) -> str:
        if not self._log_path or not self._log_path.exists():
            return ""
        tail = self._log_path.read_text(errors="replace").strip().splitlines()[-lines:]
        return " | ".join(t.strip() for t in tail)[-600:]

    def _launch(self, python: Path) -> None:
        home = Path(_settings().data_dir).expanduser().resolve() / "searxng"
        tmp = home / "tmp"  # private temp dir: SearXNG keeps sqlite caches there
        tmp.mkdir(parents=True, exist_ok=True)
        secret_file = home / "secret"
        if not secret_file.exists():
            secret_file.write_text(secrets.token_hex(32))
            secret_file.chmod(0o600)
        port = _settings().searxng_port or _free_port()
        settings_path = home / "settings.yml"
        settings_path.write_text(render_settings(port, secret_file.read_text().strip()))
        env = {
            **os.environ,
            "SEARXNG_SETTINGS_PATH": str(settings_path),
            "SEARXNG_PORT": str(port),
            "SEARXNG_BIND_ADDRESS": "127.0.0.1",
            "TMPDIR": str(tmp),
        }
        self._log_path = home / "searxng.log"
        self._log_path.write_bytes(b"")  # one log per start, so the tail is about this run
        log = open(self._log_path, "ab")  # noqa: SIM115  (kept open for the child)
        self._proc = subprocess.Popen(
            [str(python), "-m", "searx.webapp"],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        self._url = f"http://127.0.0.1:{port}"
        self._ready = False

    def _start(self, wait: float | None = None) -> str | None:
        python = searxng_python()
        if python is None:
            return None
        if self._proc is None or self._proc.poll() is not None:
            if self._proc is not None and not self._ready:
                # it died while starting: report why, then allow a fresh start next time
                tail = self._log_tail()
                self._proc = None
                raise RuntimeError(f"SearXNG stopped while starting: {tail}")
            self._launch(python)
        assert self._url is not None
        if self._ready and self._healthy(self._url):
            return self._url
        # still starting (or became unhealthy): wait, but never kill a slow start; the next
        # scan picks it up once it is ready
        timeout = float(_settings().searxng_start_timeout) if wait is None else wait
        deadline = time.monotonic() + timeout
        while True:
            if self._proc.poll() is not None:
                tail = self._log_tail()
                self._proc, self._ready = None, False
                raise RuntimeError(f"SearXNG stopped: {tail}")
            if self._healthy(self._url):
                self._ready = True
                return self._url
            if time.monotonic() >= deadline:
                break
            time.sleep(0.3)
        raise RuntimeError(
            f"SearXNG is still starting after {timeout:.0f}s; it keeps starting in the "
            f"background. Last log lines: {self._log_tail()}"
        )

    def warm_up(self) -> None:
        """Start SearXNG in the background so it is ready before the first scan."""

        def go() -> None:
            try:
                with self._lock:
                    self._start(wait=0)
            except Exception:  # noqa: BLE001,S110  (the first real search reports problems)
                pass

        threading.Thread(target=go, name="searxng-warmup", daemon=True).start()

    async def url(self) -> str | None:
        """Base URL of the running instance (starting it if needed), or None if not installed."""

        def locked() -> str | None:
            with self._lock:
                return self._start()

        return await asyncio.to_thread(locked)

    def stop(self) -> None:
        proc, self._proc, self._url, self._ready = self._proc, None, None, False
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


_instance: EmbeddedSearxng | None = None


def embedded_searxng() -> EmbeddedSearxng:
    global _instance
    if _instance is None:
        _instance = EmbeddedSearxng()
        atexit.register(_instance.stop)
    return _instance


def install(prefix: Path | None = None, source: str = SEARXNG_TARBALL) -> Path:
    """Create a virtualenv at ``prefix`` and install the pinned SearXNG into it."""
    prefix = (prefix or default_prefix()).resolve()
    python = venv_python(prefix)

    def run(*cmd: str | Path) -> None:
        print("+", " ".join(map(str, cmd)), flush=True)
        subprocess.run([str(c) for c in cmd], check=True)

    if not python.exists():
        run(sys.executable, "-m", "venv", prefix)
    pip = (python, "-m", "pip", "install", "--disable-pip-version-check", "-q")
    run(*pip, "-U", "pip", "setuptools", "wheel", "pyyaml", "msgspec", "typing-extensions",
        "pybind11")  # fmt: skip
    with tempfile.TemporaryDirectory() as tmp:
        if Path(source).is_dir():  # a local checkout, e.g. for offline installs
            src = Path(source)
        else:
            archive = Path(tmp) / "searxng.tar.gz"
            print(f"+ download {source}", flush=True)
            urllib.request.urlretrieve(source, archive)  # noqa: S310
            with tarfile.open(archive) as tar:
                tar.extractall(tmp, filter="data")
            src = next(p for p in Path(tmp).iterdir() if p.is_dir())
        frozen = src / "searx" / "version_frozen.py"
        if not frozen.exists() and not (src / ".git").exists():
            # SearXNG reads its version from git; a source archive has none, so freeze it
            short = SEARXNG_COMMIT[:7]
            frozen.write_text(
                f'VERSION_STRING = "{SEARXNG_VERSION}+{short}"\n'
                f'VERSION_TAG = "{SEARXNG_VERSION}+{short}"\n'
                f'DOCKER_TAG = "{SEARXNG_VERSION}-{short}"\n'
                'GIT_URL = "https://github.com/searxng/searxng"\n'
                'GIT_BRANCH = "master"\n'
            )
        run(*pip, "-r", src / "requirements.txt")
        run(*pip, "--use-pep517", "--no-build-isolation", src)
    run(python, "-c", "import searx, flask, lxml")  # webapp itself exits without settings
    return prefix

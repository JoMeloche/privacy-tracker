import asyncio
import importlib
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select
from starlette.middleware.sessions import SessionMiddleware

from pts import __version__
from pts.auth.deps import LoginRequired
from pts.auth.oidc import setup_oidc
from pts.auth.passwords import hash_password
from pts.config import get_settings
from pts.db import create_all, sessionmaker
from pts.jobs import queue
from pts.models import Role, User

# Feature routers, as "pts.<feature>.<module>:<attribute>". Each is mounted at "/<feature>",
# so "pts.removal.api:router" serves under /removal.
FEATURE_ROUTERS: list[str] = [
    "pts.removal.api:router",
    "pts.account.routes:router",
    "pts.teams.api:router",
    "pts.monitoring.pages:router",
]


async def bootstrap_admin() -> None:
    settings = get_settings()
    if not (settings.bootstrap_admin_email and settings.bootstrap_admin_password):
        return
    async with sessionmaker()() as session:
        if await session.scalar(select(func.count()).select_from(User)):
            return
        session.add(
            User(
                email=settings.bootstrap_admin_email.strip().lower(),
                display_name="Administrator",
                role=Role.admin,
                password_hash=hash_password(settings.bootstrap_admin_password),
            )
        )
        await session.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await create_all()
    await bootstrap_admin()
    settings = get_settings()
    if settings.mode == "local" and settings.searxng_embedded and not settings.searxng_url:
        from pts.search.embedded import embedded_searxng, searxng_python

        if searxng_python():  # local mode runs scans in this process
            embedded_searxng().warm_up()
    cron = None
    if settings.mode == "local":  # no arq worker: run the periodic jobs in this process
        from pts.jobs import local_cron

        cron = local_cron.start()
    yield
    if cron is not None:
        cron.cancel()
        with suppress(asyncio.CancelledError):
            await cron
    await queue.close()


def create_app() -> FastAPI:
    settings = get_settings()
    if settings.mode == "server" and settings.secret_key == "change-me":
        raise RuntimeError("Set PTS_SECRET_KEY to a long random value before running the server")

    app = FastAPI(title="Privacy Trace Scanner", version=__version__, lifespan=lifespan)
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        session_cookie="pts_session",
        same_site="lax",
        https_only=settings.secure_cookies,
        max_age=60 * 60 * 12,
    )
    setup_oidc(settings)

    @app.exception_handler(LoginRequired)
    async def login_required(request: Request, exc: LoginRequired):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "Not signed in"}, status_code=401)
        nxt = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={quote(nxt)}", status_code=303)

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        return {"status": "ok", "version": __version__}

    from pts.api import router as api_router
    from pts.auth.routes import router as auth_router
    from pts.web.files import router as files_router
    from pts.web.routes import router as web_router

    app.include_router(auth_router)
    app.include_router(api_router)
    app.include_router(web_router)
    app.include_router(files_router)
    for spec in FEATURE_ROUTERS:
        module, attr = spec.split(":")
        prefix = "/" + module.split(".")[1]
        app.include_router(getattr(importlib.import_module(module), attr), prefix=prefix)

    app.mount(
        "/static", StaticFiles(directory=Path(__file__).parent / "web" / "static"), name="static"
    )
    return app

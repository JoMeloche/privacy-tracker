import time
import uuid
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts import audit
from pts.account.models import UserTotp
from pts.account.security import check_second_factor
from pts.auth.csrf import verify_csrf
from pts.auth.deps import start_session
from pts.auth.oidc import groups_from_claims, oauth
from pts.auth.passwords import verify_password
from pts.config import get_settings
from pts.db import get_session
from pts.models import Role, User
from pts.web.templating import render

router = APIRouter()


def _safe_next(next_url: str | None) -> str:
    """Only allow relative redirects back into this app."""
    if not next_url:
        return "/"
    parsed = urlparse(next_url)
    if parsed.scheme or parsed.netloc or not next_url.startswith("/") or next_url.startswith("//"):
        return "/"
    return next_url


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: str = "/", error: str = ""):
    if get_settings().mode == "local":
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", next=_safe_next(next), error=error)


@router.post("/login", dependencies=[Depends(verify_csrf)])
async def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    next: str = Form("/"),
    session: AsyncSession = Depends(get_session),
):
    settings = get_settings()
    if not settings.local_login_enabled:
        return render(
            request, "login.html", next=next, error="Password login is disabled.", status_code=403
        )
    user = await session.scalar(select(User).where(User.email == email.strip().lower()))
    if user is None or not user.is_active or not verify_password(user.password_hash, password):
        await audit.record(session, "login.failed", target=email, ip=_ip(request))
        return render(
            request, "login.html", next=next, error="Wrong email or password.", status_code=401
        )
    if await session.get(UserTotp, user.id) is not None:
        # Password is right; the authenticator code comes next. Not signed in until then.
        request.session.clear()
        request.session["pending_2fa"] = {
            "uid": str(user.id),
            "next": _safe_next(next),
            "at": int(time.time()),
            "tries": 0,
        }
        return RedirectResponse("/login/2fa", status_code=303)
    start_session(request, user)
    await audit.record(session, "login.password", user_id=user.id, ip=_ip(request))
    return RedirectResponse(_safe_next(next), status_code=303)


PENDING_2FA_SECONDS = 300
MAX_2FA_TRIES = 5


def _pending_2fa(request: Request) -> dict | None:
    pending = request.session.get("pending_2fa")
    if not isinstance(pending, dict):
        return None
    if time.time() - pending.get("at", 0) > PENDING_2FA_SECONDS:
        request.session.pop("pending_2fa", None)
        return None
    return pending


@router.get("/login/2fa", response_class=HTMLResponse)
async def login_2fa_page(request: Request):
    if _pending_2fa(request) is None:
        return RedirectResponse("/login?error=Sign+in+again", status_code=303)
    return render(request, "login_2fa.html", error="")


@router.post("/login/2fa", dependencies=[Depends(verify_csrf)])
async def login_2fa_submit(
    request: Request,
    code: str = Form(...),
    session: AsyncSession = Depends(get_session),
):
    pending = _pending_2fa(request)
    if pending is None:
        return RedirectResponse("/login?error=Sign+in+again", status_code=303)
    try:
        user = await session.get(User, uuid.UUID(pending["uid"]))
    except (KeyError, ValueError):
        user = None
    second = await session.get(UserTotp, user.id) if user is not None else None
    if user is None or not user.is_active or second is None:
        request.session.pop("pending_2fa", None)
        return RedirectResponse("/login?error=Sign+in+again", status_code=303)

    how = check_second_factor(second, code)
    if how is None:
        pending["tries"] = pending.get("tries", 0) + 1
        await audit.record(session, "login.2fa_failed", user_id=user.id, ip=_ip(request))
        if pending["tries"] >= MAX_2FA_TRIES:
            request.session.pop("pending_2fa", None)
            return RedirectResponse("/login?error=Too+many+wrong+codes", status_code=303)
        request.session["pending_2fa"] = pending
        return render(
            request, "login_2fa.html", error="That code didn't work. Try again.", status_code=401
        )
    start_session(request, user)
    await audit.record(
        session, "login.password", user_id=user.id, ip=_ip(request), detail={"second_factor": how}
    )
    return RedirectResponse(_safe_next(pending.get("next")), status_code=303)


@router.get("/auth/oidc/login")
async def oidc_login(request: Request, next: str = "/"):
    settings = get_settings()
    if not settings.oidc_enabled:
        return RedirectResponse("/login?error=SSO+is+not+configured", status_code=303)
    request.session["next"] = _safe_next(next)
    redirect_uri = settings.base_url.rstrip("/") + "/auth/oidc/callback"
    return await oauth.oidc.authorize_redirect(request, redirect_uri)


@router.get("/auth/oidc/callback")
async def oidc_callback(request: Request, session: AsyncSession = Depends(get_session)):
    settings = get_settings()
    if not settings.oidc_enabled:
        return RedirectResponse("/login", status_code=303)
    try:
        token = await oauth.oidc.authorize_access_token(request)
    except Exception:  # noqa: BLE001  (authlib raises several error types)
        return RedirectResponse("/login?error=Sign-in+failed", status_code=303)
    claims = dict(token.get("userinfo") or {})
    subject, email = claims.get("sub"), (claims.get("email") or "").strip().lower()
    if not subject or not email:
        return RedirectResponse("/login?error=Your+account+has+no+email", status_code=303)

    user = await session.scalar(select(User).where(User.oidc_subject == subject))
    if user is None:
        # Link to an existing account with the same email (e.g. the bootstrap admin).
        user = await session.scalar(select(User).where(User.email == email))
        if user is None:
            user = User(email=email, is_active=True)
            session.add(user)
        user.oidc_subject = subject
    if not user.is_active:
        return RedirectResponse("/login?error=Account+disabled", status_code=303)
    user.display_name = claims.get("name") or claims.get("preferred_username") or user.display_name
    # The identity provider is the source of truth for the admin role.
    is_admin = settings.oidc_admin_group in groups_from_claims(claims)
    user.role = Role.admin if is_admin else Role.user
    await session.flush()

    next_url = request.session.get("next", "/")
    start_session(request, user)
    await audit.record(session, "login.oidc", user_id=user.id, ip=_ip(request))
    return RedirectResponse(_safe_next(next_url), status_code=303)


@router.post("/logout", dependencies=[Depends(verify_csrf)])
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)

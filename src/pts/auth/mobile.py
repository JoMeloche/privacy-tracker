"""Sign-in for the mobile app.

Two ways in, both ending with a bearer token the app keeps in the device's
secure storage:

* **Email and password**: ``POST /api/auth/token``.
* **Browser sign-in (SSO)**: the app opens ``/auth/mobile/authorize`` in the
  system browser with a PKCE ``code_challenge``. That page uses the normal web
  login (Authentik or the password form), asks the person to confirm, then
  redirects to the app's ``ptscanner://auth`` link with a one-time code. The app
  trades the code and its PKCE verifier for a token at
  ``POST /api/auth/mobile/exchange``. Authentik needs no extra redirect URI,
  because the server stays the OIDC client.
"""

import re
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts import __version__, audit
from pts.auth.csrf import verify_csrf
from pts.auth.deps import bearer_token, current_user
from pts.auth.passwords import verify_password
from pts.auth.tokens import issue_code, issue_token, redeem_code, revoke_token
from pts.config import get_settings
from pts.db import get_session
from pts.models import User
from pts.web.templating import render

router = APIRouter()

CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _user_json(user: User) -> dict:
    return {
        "id": str(user.id),
        "email": user.email,
        "name": user.display_name,
        "role": user.role.value,
    }


async def _token_response(session: AsyncSession, user: User, device: str) -> dict:
    raw, row = await issue_token(session, user, device)
    await session.commit()
    return {
        "token": raw,
        "token_type": "bearer",
        "expires_at": row.expires_at.isoformat(),
        "user": _user_json(user),
    }


@router.get("/api/auth/config")
async def auth_config():
    """Public: tells the app which sign-in options to show."""
    s = get_settings()
    return {
        "name": "Privacy Trace Scanner",
        "version": __version__,
        "mode": s.mode,
        "password_login": s.mode == "server" and s.local_login_enabled,
        "sso": s.mode == "server" and s.oidc_enabled,
        "sso_name": s.oidc_display_name,
    }


class PasswordLogin(BaseModel):
    email: str
    password: str
    device_name: str = Field("", max_length=200)


@router.post("/api/auth/token")
async def password_token(
    body: PasswordLogin, request: Request, session: AsyncSession = Depends(get_session)
):
    settings = get_settings()
    if settings.mode != "server" or not settings.local_login_enabled:
        raise HTTPException(403, "Password sign-in is disabled")
    email = body.email.strip().lower()
    user = await session.scalar(select(User).where(User.email == email))
    if user is None or not user.is_active or not verify_password(user.password_hash, body.password):
        await audit.record(
            session, "login.failed", target=email, ip=_ip(request), detail={"client": "api"}
        )
        raise HTTPException(401, "Wrong email or password")
    await audit.record(
        session,
        "login.token",
        user_id=user.id,
        ip=_ip(request),
        detail={"device": body.device_name, "method": "password"},
        commit=False,
    )
    return await _token_response(session, user, body.device_name)


class CodeExchange(BaseModel):
    code: str = Field(..., max_length=200)
    code_verifier: str = Field(..., min_length=43, max_length=128)
    device_name: str = Field("", max_length=200)


@router.post("/api/auth/mobile/exchange")
async def exchange_code(
    body: CodeExchange, request: Request, session: AsyncSession = Depends(get_session)
):
    user = await redeem_code(session, body.code, body.code_verifier)
    if user is None:
        raise HTTPException(400, "This sign-in link has expired. Please try again.")
    await audit.record(
        session,
        "login.token",
        user_id=user.id,
        ip=_ip(request),
        detail={"device": body.device_name, "method": "browser"},
        commit=False,
    )
    return await _token_response(session, user, body.device_name)


@router.post("/api/auth/logout", status_code=204)
async def token_logout(request: Request, session: AsyncSession = Depends(get_session)):
    raw = bearer_token(request)
    if raw:
        await revoke_token(session, raw)


def _check_authorize_params(redirect_uri: str, code_challenge: str, state: str) -> None:
    if redirect_uri not in get_settings().mobile_redirect_uri_list:
        raise HTTPException(400, "This app link is not allowed")
    if not CHALLENGE_RE.match(code_challenge):
        raise HTTPException(400, "Missing or invalid code_challenge")
    if len(state) > 200:
        raise HTTPException(400, "state is too long")


@router.get("/auth/mobile/authorize", response_class=HTMLResponse)
async def authorize_page(
    request: Request,
    redirect_uri: str,
    code_challenge: str,
    state: str = "",
    device_name: str = "",
    user: User = Depends(current_user),  # not signed in: goes to /login and comes back
):
    _check_authorize_params(redirect_uri, code_challenge, state)
    return render(
        request,
        "mobile_authorize.html",
        user=user,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        state=state,
        device_name=device_name[:200],
    )


@router.post("/auth/mobile/authorize", dependencies=[Depends(verify_csrf)])
async def authorize_confirm(
    redirect_uri: str = Form(...),
    code_challenge: str = Form(...),
    state: str = Form(""),
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    _check_authorize_params(redirect_uri, code_challenge, state)
    code = await issue_code(session, user, code_challenge)
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(
        redirect_uri + sep + urlencode({"code": code, "state": state}), status_code=303
    )

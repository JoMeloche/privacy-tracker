"""Account page (/account): personal API tokens and two-factor login."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts import audit
from pts.account.models import ApiToken, UserTotp
from pts.account.security import check_second_factor
from pts.auth import tokens, totp
from pts.auth.csrf import verify_csrf
from pts.auth.deps import current_user
from pts.auth.passwords import verify_password
from pts.config import get_settings
from pts.db import get_session
from pts.models import User
from pts.web.templating import render

router = APIRouter()

EXPIRY_CHOICES = {"30": 30, "90": 90, "365": 365, "never": None}
MAX_TOKENS = 25


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def can_use_2fa(user: User) -> bool:
    """Two-factor login protects password sign-in; SSO users get it from their provider."""
    return get_settings().mode == "server" and bool(user.password_hash)


async def _render(request: Request, user: User, session: AsyncSession, status_code=200, **extra):
    rows = (
        await session.scalars(
            select(ApiToken)
            .where(ApiToken.user_id == user.id, ApiToken.revoked_at.is_(None))
            .order_by(ApiToken.created_at.desc())
        )
    ).all()
    second = await session.get(UserTotp, user.id)
    return render(
        request,
        "account.html",
        status_code=status_code,
        user=user,
        api_tokens=rows,
        now=datetime.now(UTC).replace(tzinfo=None),
        two_factor=second,
        can_use_2fa=can_use_2fa(user),
        base_url=get_settings().base_url.rstrip("/"),
        **extra,
    )


@router.get("/", response_class=HTMLResponse)
async def account_page(
    request: Request,
    msg: str = "",
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    flash = {
        "revoked": "Token revoked. Scripts using it stop working right away.",
        "2fa-off": "Two-factor login is off.",
    }.get(msg)
    return await _render(
        request, user, session, flash={"kind": "ok", "text": flash} if flash else None
    )


# ---- API tokens -------------------------------------------------------------------------


@router.post("/tokens", dependencies=[Depends(verify_csrf)])
async def create_token(
    request: Request,
    name: str = Form(...),
    expires: str = Form("90"),
    read_only: bool = Form(False),
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    if expires not in EXPIRY_CHOICES:
        raise HTTPException(400, "Unknown expiry")
    if not name.strip():
        raise HTTPException(400, "Give the token a name")
    active = await session.scalars(
        select(ApiToken.id).where(ApiToken.user_id == user.id, ApiToken.revoked_at.is_(None))
    )
    if len(active.all()) >= MAX_TOKENS:
        raise HTTPException(400, f"You can have {MAX_TOKENS} tokens at most. Revoke one first.")
    row, secret = await tokens.create(
        session, user.id, name, read_only=read_only, days=EXPIRY_CHOICES[expires]
    )
    await audit.record(
        session,
        "token.create",
        user_id=user.id,
        target=row.name,
        ip=_ip(request),
        detail={"token_id": str(row.id), "read_only": read_only, "expires": expires},
    )
    # shown once, never stored in clear
    return await _render(request, user, session, new_token=secret, new_token_name=row.name)


@router.post("/tokens/{token_id}/revoke", dependencies=[Depends(verify_csrf)])
async def revoke_token(
    request: Request,
    token_id: uuid.UUID,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    row = await session.get(ApiToken, token_id)
    if row is None or row.user_id != user.id:
        raise HTTPException(404, "Token not found")
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        await audit.record(
            session,
            "token.revoke",
            user_id=user.id,
            target=row.name,
            ip=_ip(request),
            detail={"token_id": str(row.id)},
        )
    return RedirectResponse("/account/?msg=revoked", status_code=303)


# ---- Two-factor login -------------------------------------------------------------------


def _require_2fa_capable(user: User) -> None:
    if not can_use_2fa(user):
        raise HTTPException(400, "Two-factor login is only for accounts with a password")


async def _render_setup(request: Request, user: User, secret: str, error: str = "", status=200):
    uri = totp.provisioning_uri(secret, user.email)
    return render(
        request,
        "account_2fa_setup.html",
        status_code=status,
        user=user,
        secret=" ".join(secret[i : i + 4] for i in range(0, len(secret), 4)),
        qr=totp.qr_svg(uri),
        error=error,
    )


@router.get("/2fa/setup", response_class=HTMLResponse)
async def setup_2fa(
    request: Request,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    _require_2fa_capable(user)
    if await session.get(UserTotp, user.id) is not None:
        return RedirectResponse("/account/", status_code=303)
    secret = totp.new_secret()
    # the signed session cookie is readable by its holder, so keep the secret encrypted
    request.session["totp_setup"] = totp.encrypt(secret)
    return await _render_setup(request, user, secret)


@router.post("/2fa/enable", dependencies=[Depends(verify_csrf)])
async def enable_2fa(
    request: Request,
    code: str = Form(...),
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    _require_2fa_capable(user)
    if await session.get(UserTotp, user.id) is not None:
        return RedirectResponse("/account/", status_code=303)
    secret = totp.decrypt(request.session.get("totp_setup", ""))
    if not secret:
        return RedirectResponse("/account/2fa/setup", status_code=303)
    step = totp.verify(secret, code)
    if step is None:
        return await _render_setup(
            request,
            user,
            secret,
            error="That code didn't match. Check your phone's clock and try the newest code.",
            status=400,
        )
    codes = totp.new_recovery_codes()
    session.add(
        UserTotp(
            user_id=user.id,
            secret=totp.encrypt(secret),
            last_step=step,
            recovery_codes=[totp.hash_code(c) for c in codes],
        )
    )
    request.session.pop("totp_setup", None)
    await audit.record(session, "2fa.enable", user_id=user.id, ip=_ip(request))
    return render(request, "account_2fa_codes.html", user=user, codes=codes, fresh=True)


async def _check_2fa_form(user: User, session: AsyncSession, password: str, code: str):
    second = await session.get(UserTotp, user.id)
    if second is None:
        raise HTTPException(400, "Two-factor login is not on")
    if not verify_password(user.password_hash, password):
        return second, False
    return second, check_second_factor(second, code) is not None


@router.post("/2fa/disable", dependencies=[Depends(verify_csrf)])
async def disable_2fa(
    request: Request,
    password: str = Form(...),
    code: str = Form(...),
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    second, ok = await _check_2fa_form(user, session, password, code)
    if not ok:
        return await _render(
            request,
            user,
            session,
            status_code=400,
            flash={
                "kind": "error",
                "text": "Wrong password or code. Two-factor login is still on.",
            },
        )
    await session.delete(second)
    await audit.record(session, "2fa.disable", user_id=user.id, ip=_ip(request))
    return RedirectResponse("/account/?msg=2fa-off", status_code=303)


@router.post("/2fa/recovery", dependencies=[Depends(verify_csrf)])
async def new_recovery_codes(
    request: Request,
    password: str = Form(...),
    code: str = Form(...),
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    second, ok = await _check_2fa_form(user, session, password, code)
    if not ok:
        return await _render(
            request,
            user,
            session,
            status_code=400,
            flash={
                "kind": "error",
                "text": "Wrong password or code. Recovery codes didn't change.",
            },
        )
    codes = totp.new_recovery_codes()
    second.recovery_codes = [totp.hash_code(c) for c in codes]
    await audit.record(session, "2fa.recovery_codes", user_id=user.id, ip=_ip(request))
    return render(request, "account_2fa_codes.html", user=user, codes=codes, fresh=False)

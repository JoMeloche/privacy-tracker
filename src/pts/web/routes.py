"""HTML pages: dashboard, new scan, scan detail, and admin pages."""

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts import app_settings, audit, reports, score
from pts.auth.csrf import verify_csrf
from pts.auth.deps import current_user, require_admin
from pts.config import get_settings
from pts.db import get_session
from pts.jobs.queue import enqueue
from pts.models import AuditLog, Role, ScanJob, User
from pts.scanners import SCANNERS, ScanResult
from pts.web.templating import render

router = APIRouter()


def visible_jobs(user: User):
    q = select(ScanJob).order_by(ScanJob.created_at.desc())
    return q if user.is_admin else q.where(ScanJob.user_id == user.id)


async def create_scan_job(
    session: AsyncSession,
    user: User,
    scanner: str,
    target: str,
    purpose: str,
    options: dict | None = None,
    ip: str = "",
) -> ScanJob:
    if scanner not in SCANNERS:
        raise HTTPException(400, f"Unknown scanner {scanner!r}")
    target, purpose = target.strip(), purpose.strip()
    if not target:
        raise HTTPException(400, "Target is required")
    if len(target) > 1000:
        raise HTTPException(400, "Target is too long (1000 characters at most)")
    if not purpose:
        raise HTTPException(400, "Please say why you are running this scan")
    job = ScanJob(
        user_id=user.id, scanner=scanner, target=target, purpose=purpose, options=options or {}
    )
    session.add(job)
    await session.flush()
    await audit.record(
        session,
        "scan.create",
        user_id=user.id,
        target=target,
        purpose=purpose,
        ip=ip,
        detail={"scanner": scanner, "job_id": str(job.id)},
    )
    await enqueue("run_scan", str(job.id))
    return job


async def save_upload(upload: UploadFile) -> Path:
    settings = get_settings()
    folder = Path(settings.data_dir) / "uploads"
    folder.mkdir(parents=True, exist_ok=True)
    suffix = Path(upload.filename or "").suffix[:16]
    dest = folder / f"{uuid.uuid4().hex}{suffix}"
    limit, size = settings.max_upload_mb * 1024 * 1024, 0
    with dest.open("wb") as fh:
        while chunk := await upload.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                fh.close()
                dest.unlink(missing_ok=True)
                raise HTTPException(413, f"File is larger than {settings.max_upload_mb} MB")
            fh.write(chunk)
    return dest


@router.get("/", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    jobs = (await session.scalars(visible_jobs(user).limit(50))).all()
    privacy = await score.for_user(session, user.id)
    return render(
        request,
        "dashboard.html",
        user=user,
        jobs=jobs,
        score=privacy,
        score_chart=score.chart(privacy.history),
    )


@router.get("/scans/new", response_class=HTMLResponse)
async def new_scan(request: Request, user: User = Depends(current_user)):
    # "Scan everything" first; the pipeline test scanner stays API-only
    scanners = sorted(
        (s for s in SCANNERS.values() if s.name != "echo"), key=lambda s: s.name != "everything"
    )
    return render(request, "new_scan.html", user=user, scanners=scanners)


@router.post("/scans", dependencies=[Depends(verify_csrf)])
async def submit_scan(
    request: Request,
    scanner: str = Form(...),
    target: str = Form(""),
    purpose: str = Form(""),
    file: UploadFile | None = File(None),
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    options: dict = {}
    if scanner in SCANNERS and SCANNERS[scanner].target_kind == "file":
        if file is None or not file.filename:
            raise HTTPException(400, "Choose a file to scan")
        options["original_filename"] = file.filename
        target = str(await save_upload(file))
    elif scanner in SCANNERS and SCANNERS[scanner].target_kind != "mixed":
        lines = [x.strip() for x in target.splitlines() if x.strip()]
        if len(lines) > 1:
            raise HTTPException(
                400,
                f"{SCANNERS[scanner].title} checks one value at a time. "
                "Use Scan everything to check several at once.",
            )
        target = lines[0] if lines else ""
    job = await create_scan_job(
        session,
        user,
        scanner,
        target,
        purpose,
        options,
        ip=request.client.host if request.client else "",
    )
    return RedirectResponse(f"/scans/{job.id}", status_code=303)


@router.get("/scans/{job_id}", response_class=HTMLResponse)
async def scan_detail(
    request: Request,
    job_id: uuid.UUID,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    job = await session.get(ScanJob, job_id)
    if job is None or (job.user_id != user.id and not user.is_admin):
        raise HTTPException(404, "Scan not found")
    return render(request, "scan_detail.html", user=user, job=job)


@router.get("/scans/{job_id}/report.{fmt}")
async def scan_report(
    job_id: uuid.UUID,
    fmt: str,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    if fmt not in reports.FORMATS and fmt != "pdf":
        raise HTTPException(404, "Unknown report format")
    job = await session.get(ScanJob, job_id)
    if job is None or (job.user_id != user.id and not user.is_admin):
        raise HTTPException(404, "Scan not found")
    if not job.result:
        raise HTTPException(409, "This scan has no results yet")
    result = ScanResult.model_validate(job.result)
    if fmt == "pdf":
        from pts.reports_pdf import MEDIA_TYPE, scan_pdf

        body, media_type = scan_pdf(result), MEDIA_TYPE
    else:
        body, media_type = reports.export(result, fmt)
    filename = f"pts-{job.scanner}-{str(job.id)[:8]}.{fmt}"
    return Response(
        body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/admin/users", response_class=HTMLResponse)
async def admin_users(
    request: Request,
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
):
    users = (await session.scalars(select(User).order_by(User.created_at))).all()
    return render(request, "admin_users.html", user=user, users=users, roles=list(Role))


@router.post("/admin/users/{user_id}", dependencies=[Depends(verify_csrf)])
async def admin_update_user(
    request: Request,
    user_id: uuid.UUID,
    role: Role = Form(...),
    is_active: bool = Form(False),
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
):
    target = await session.get(User, user_id)
    if target is None:
        raise HTTPException(404, "User not found")
    if target.id == user.id and (role != Role.admin or not is_active):
        raise HTTPException(400, "You can't remove your own admin role or disable yourself")
    target.role, target.is_active = role, is_active
    await audit.record(
        session,
        "user.update",
        user_id=user.id,
        target=target.email,
        detail={"role": role.value, "is_active": is_active},
    )
    return RedirectResponse("/admin/users", status_code=303)


@router.get("/admin/audit", response_class=HTMLResponse)
async def admin_audit(
    request: Request,
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
):
    rows = (
        await session.execute(
            select(AuditLog, User.email)
            .outerjoin(User, AuditLog.user_id == User.id)
            .order_by(AuditLog.created_at.desc())
            .limit(500)
        )
    ).all()
    return render(request, "admin_audit.html", user=user, rows=rows)


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(
    request: Request,
    saved: str = "",
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
):
    return await _render_settings(request, user, session, flash=_flash_for(saved))


def _flash_for(saved: str) -> dict | None:
    if saved == "1":
        return {"kind": "ok", "text": "Settings saved. New scans use them right away."}
    if saved == "0":
        return {"kind": "ok", "text": "Nothing changed."}
    return None


async def _render_settings(request, user, session, flash=None, status_code=200):
    rows = await app_settings.describe(session)
    return render(
        request,
        "settings.html",
        status_code=status_code,
        user=user,
        keys=[r for r in rows if r["field"].group == "keys"],
        scanning=[r for r in rows if r["field"].group == "scanning"],
        flash=flash,
    )


@router.post("/settings", dependencies=[Depends(verify_csrf)])
async def save_settings(
    request: Request,
    user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
):
    form = await request.form()
    values = {f.key: str(form[f.key]) for f in app_settings.FIELDS if f.key in form}
    clear = {str(v) for v in form.getlist("clear")}
    try:
        changed = await app_settings.save(session, values, clear, user_id=user.id)
    except app_settings.InvalidSetting as exc:  # raised before anything is written
        return await _render_settings(
            request, user, session, flash={"kind": "error", "text": str(exc)}, status_code=400
        )
    if changed:
        # record which settings changed, never their values
        await audit.record(
            session,
            "settings.update",
            user_id=user.id,
            ip=request.client.host if request.client else "",
            detail={"changed": changed},
        )
    return RedirectResponse(f"/settings?saved={1 if changed else 0}", status_code=303)


@router.get("/guide", response_class=HTMLResponse)
async def guide(request: Request, user: User = Depends(current_user)):
    scanners = [s for s in SCANNERS.values() if s.name != "echo"]
    scanners.sort(key=lambda s: s.name != "everything")
    return render(request, "guide.html", user=user, scanners=scanners)

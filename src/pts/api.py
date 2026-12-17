"""JSON API (same session cookie as the web UI)."""

import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from pts.auth.deps import current_user
from pts.db import get_session
from pts.models import ScanJob, User
from pts.scanners import SCANNERS
from pts.web.routes import create_scan_job, save_upload, visible_jobs

router = APIRouter(prefix="/api")


class ScanRequest(BaseModel):
    scanner: str
    target: str
    purpose: str
    options: dict[str, Any] = {}


def job_json(job: ScanJob) -> dict[str, Any]:
    return {
        "id": str(job.id),
        "scanner": job.scanner,
        "target": job.target,
        "label": (job.options or {}).get("original_filename") or job.target,
        "purpose": job.purpose,
        "status": job.status.value,
        "error": job.error,
        "result": job.result,
        "created_at": job.created_at.isoformat(),
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
    }


@router.get("/me")
async def me(user: User = Depends(current_user)):
    return {
        "id": str(user.id),
        "email": user.email,
        "name": user.display_name,
        "role": user.role.value,
    }


@router.get("/scanners")
async def list_scanners(user: User = Depends(current_user)):
    return [
        {
            "name": s.name,
            "title": s.title,
            "description": s.description,
            "target_kind": s.target_kind,
        }
        for s in SCANNERS.values()
    ]


@router.post("/scans", status_code=201)
async def create_scan(
    body: ScanRequest,
    request: Request,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    if body.scanner in SCANNERS and SCANNERS[body.scanner].target_kind == "file":
        raise HTTPException(400, "File scans must be uploaded through the web form")
    job = await create_scan_job(
        session,
        user,
        body.scanner,
        body.target,
        body.purpose,
        body.options,
        ip=request.client.host if request.client else "",
    )
    return job_json(job)


@router.post("/scans/upload", status_code=201)
async def upload_scan(
    request: Request,
    file: UploadFile = File(...),
    purpose: str = Form(""),
    scanner: str = Form("metadata"),
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    """File scans (metadata) from API clients, e.g. a photo picked in the mobile app."""
    if scanner not in SCANNERS or SCANNERS[scanner].target_kind != "file":
        raise HTTPException(400, "This scanner does not take a file")
    if not file.filename:
        raise HTTPException(400, "Choose a file to scan")
    if not purpose.strip():
        raise HTTPException(400, "Please say why you are running this scan")
    target = str(await save_upload(file))
    job = await create_scan_job(
        session,
        user,
        scanner,
        target,
        purpose,
        {"original_filename": file.filename},
        ip=request.client.host if request.client else "",
    )
    return job_json(job)


@router.get("/scans")
async def list_scans(
    user: User = Depends(current_user), session: AsyncSession = Depends(get_session)
):
    return [job_json(j) for j in (await session.scalars(visible_jobs(user).limit(100))).all()]


@router.get("/scans/{job_id}")
async def get_scan(
    job_id: uuid.UUID,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    job = await session.get(ScanJob, job_id)
    if job is None or (job.user_id != user.id and not user.is_admin):
        raise HTTPException(404, "Scan not found")
    return job_json(job)

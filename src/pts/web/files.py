"""Download a copy of an uploaded file with its metadata removed."""

import tempfile
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.background import BackgroundTask

from pts import audit
from pts.auth.deps import current_user
from pts.db import get_session
from pts.models import ScanJob, User
from pts.scanners.metadata import find_exiftool, strip_metadata

router = APIRouter()


def cleaned_name(original: str, fallback: str) -> str:
    name = Path(original or fallback).name
    stem, suffix = Path(name).stem or "file", Path(fallback).suffix or Path(name).suffix
    # keep the header value plain: no quotes, slashes or control characters
    stem = "".join(ch for ch in stem if ch.isprintable() and ch not in '"\\/;')[:120] or "file"
    return f"{stem}-cleaned{suffix}"


@router.get("/scans/{job_id}/cleaned")
async def download_cleaned(
    job_id: uuid.UUID,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
):
    job = await session.get(ScanJob, job_id)
    if job is None or (job.user_id != user.id and not user.is_admin):
        raise HTTPException(404, "Scan not found")
    if job.scanner != "metadata":
        raise HTTPException(404, "Only file metadata scans have a cleaned copy")
    source = Path(job.target)
    if not source.is_file():
        raise HTTPException(410, "The uploaded file is no longer on the server")
    if not find_exiftool():
        raise HTTPException(503, "ExifTool is not installed on the server")

    folder = Path(tempfile.mkdtemp(prefix="pts-clean-"))
    output = folder / f"clean{source.suffix}"
    try:
        await strip_metadata(str(source), str(output))
    except RuntimeError as exc:
        output.unlink(missing_ok=True)
        folder.rmdir()
        raise HTTPException(422, f"Could not clean this file: {exc}") from exc

    def cleanup() -> None:
        output.unlink(missing_ok=True)
        folder.rmdir()

    await audit.record(
        session, "scan.download_cleaned", user_id=user.id, detail={"job_id": str(job.id)}
    )
    return FileResponse(
        output,
        filename=cleaned_name(job.options.get("original_filename", ""), job.target),
        media_type="application/octet-stream",
        background=BackgroundTask(cleanup),
    )

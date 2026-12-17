import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from pts.models import AuditLog


async def record(
    session: AsyncSession,
    action: str,
    *,
    user_id: uuid.UUID | None = None,
    target: str = "",
    purpose: str = "",
    ip: str = "",
    detail: dict[str, Any] | None = None,
    commit: bool = True,
) -> None:
    session.add(
        AuditLog(
            user_id=user_id,
            action=action,
            target=target,
            purpose=purpose,
            ip=ip,
            detail=detail or {},
        )
    )
    if commit:
        await session.commit()

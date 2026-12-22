"""Workspace audit reports: one file covering every person in a workspace."""

from __future__ import annotations

import json

from sqlalchemy.ext.asyncio import AsyncSession

from pts import reports
from pts.models import User

from . import service
from .models import Workspace

REPORT_FORMATS = {"pdf": "application/pdf", **reports.FORMATS}


async def workspace_report(
    session: AsyncSession, ws: Workspace, user: User, fmt: str, latest_only: bool = True
) -> tuple[str | bytes, str]:
    """Return (body, media type). With latest_only, each person's newest scan per scanner."""
    sections = await service.report_sections(session, ws.id, latest_only=latest_only)
    who = user.display_name or user.email
    scope = (
        "Each person's most recent scan of each kind."
        if latest_only
        else "Every finished scan shared with the workspace."
    )

    if fmt == "pdf":
        from pts.reports_pdf import AuditSection, audit_pdf

        consenters = {
            u.id: (u.display_name or u.email)
            for u in [
                await session.get(User, s.subject.consent_by)
                for s in sections
                if s.subject and s.subject.consent_by
            ]
            if u
        }
        pdf_sections = []
        for s in sections:
            details: list[tuple[str, str]] = []
            if s.subject is not None:
                subj = s.subject
                details.append(("Scanned for", ", ".join(subj.identifiers.split("\n"))))
                consent = f"Recorded {subj.consent_at:%Y-%m-%d}" if subj.consent_at else "Recorded"
                if subj.consent_by in consenters:
                    consent += f" by {consenters[subj.consent_by]}"
                if subj.consent_note:
                    consent += f": {subj.consent_note}"
                details.append(("Consent", consent))
                if subj.notes:
                    details.append(("Notes", subj.notes))
            pdf_sections.append(AuditSection(s.title, s.results, details))
        body = audit_pdf(
            ws.name, pdf_sections, purpose=ws.purpose, generated_by=who, scope_note=scope
        )
        return body, REPORT_FORMATS["pdf"]

    results = [r for s in sections for r in s.results]
    if fmt == "json":
        # keep the person each result belongs to, which the plain exporter can't know
        data = json.loads(reports.to_json(results))
        data["workspace"] = {"name": ws.name, "purpose": ws.purpose, "scope": scope}
        data["people"] = [
            {
                "name": s.title,
                "summary": reports.severity_counts(s.results),
                "scans": [str(j.id) for j in s.jobs],
            }
            for s in sections
        ]
        return json.dumps(data, indent=2, ensure_ascii=False), REPORT_FORMATS["json"]
    if fmt == "html":
        return reports.to_html(results, title=f"Privacy audit: {ws.name}"), REPORT_FORMATS["html"]
    return reports.export(results, fmt)

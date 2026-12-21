# Team workspaces and PDF reports

A team workspace groups the people a team audits, such as a company's staff, with the scans run for them. Everyone in the workspace sees the same results and downloads the same audit report.

## Roles

| Role | Can do |
|---|---|
| Owner | Everything below, plus add, change and remove members, rename the workspace, delete it |
| Editor | Add and remove people, run scans, share their own scans with the workspace |
| Viewer | Read the people list, every shared scan, and download reports |

Site admins act as owners of every workspace. A workspace always keeps at least one owner.

Members are added by email. Someone added before their first sign-in (password or SSO) gets access as soon as they sign in with that email.

## People and consent

Each person has a name, the identifiers to scan (emails, usernames, full name, phone, one per line) and optional notes. Adding a person requires confirming that they know about the audit and agreed to it; who confirmed it, when, and an optional note ("signed the consent form on …") are stored and printed in the report.

**Scan** runs *Scan everything* on the person's identifiers. **Scan everyone** does it for every person. The scan's purpose is the workspace's purpose plus the person's name, so the audit log shows why each scan ran.

Scans stay owned by whoever ran them. Linking a scan to a workspace shares it; unsharing it, removing a person or deleting the workspace never deletes the scan. An editor can only share scans they could already see.

## Reports

`/teams/<id>/report.pdf` (also `.html`, `.csv`, `.json`) covers the whole workspace:

1. A cover page with the workspace, its purpose, who generated it and when, and severity totals.
2. A summary table, one row per person, most exposed first.
3. One section per person: identifiers, consent, severity counts and every finding, most severe first.

By default each person's newest scan of each kind is used. Add `?history=true` for every finished scan. The JSON report adds a `people` list with each person's totals and scan ids. Each download is recorded in the audit log.

A single scan downloads as PDF from its page (`/scans/<id>/report.pdf`), or from the workspace (`/teams/<id>/scans/<scan id>/report.pdf`).

PDFs are built with ReportLab and embed a Unicode font: DejaVu Sans when the system has it, otherwise ReportLab's bundled Bitstream Vera. Very large scans list their first 1,000 findings per section; the CSV and JSON reports have all of them.

## JSON API

Same session cookie as the web UI.

| Method | Path | |
|---|---|---|
| GET | `/teams/api/workspaces` | Workspaces you belong to, with your role |
| POST | `/teams/api/workspaces` | `{name, purpose}` |
| GET | `/teams/api/workspaces/{id}` | People, scans with results, and members (owners only) |
| POST | `/teams/api/workspaces/{id}/members` | `{email, role}`; owners only |
| DELETE | `/teams/api/workspaces/{id}/members/{member_id}` | Owners only |
| POST | `/teams/api/workspaces/{id}/people` | `{name, identifiers, consent: true, consent_note?, notes?, scan_now?}` |
| POST | `/teams/api/workspaces/{id}/people/{person_id}/scan` | Returns `{scan_id}` |
| POST | `/teams/api/workspaces/{id}/scans` | `{job_id, subject_id?}`: share one of your scans |

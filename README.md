# Privacy Trace Scanner 🛡️

A self-hosted OSINT toolkit for privacy audits. It finds where a username shows up online, maps a domain's exposed subdomains and email addresses, pulls hidden metadata out of files, and sends data removal requests for you.

It runs two ways:

- **Hosted service**: a multi-user web app in Docker, with sign-in through Authentik (or any OpenID Connect provider), built-in login pages, roles and an audit log.
- **Single install**: one command on your own computer, with no login or extra services.

> Only scan people, accounts and assets you own or are authorized to investigate. Every scan asks for a reason, and the reason is stored in the audit log with the user's name.

## Quick start: single install

```bash
pipx install git+https://github.com/JoMeloche/privacy-tracker
pts setup-search     # one time: installs the bundled SearXNG search engine
pts serve            # opens on http://127.0.0.1:8000
```

Local mode uses SQLite in the current folder and runs scans and scheduled jobs (scheduled scans, removal follow-ups) in-process while the app is open. Install `exiftool` for file metadata scans.

## Quick start: hosted service

```bash
cp .env.example .env    # set PTS_SECRET_KEY, PTS_BASE_URL and the OIDC values
docker compose up -d
```

This starts the web app, a background worker, Postgres and Redis. Put it behind a reverse proxy that terminates HTTPS and set `PTS_BASE_URL` to the public `https://` address.

### Connecting Authentik

1. In Authentik, go to **Applications → Providers → Create → OAuth2/OpenID Provider**.
   - Client type: **Confidential**
   - Redirect URI: `https://<your-pts-host>/auth/oidc/callback`
   - Scopes: `openid`, `email`, `profile` (the default `profile` mapping includes `groups`)
2. Create an **Application** that uses this provider, for example with slug `pts`.
3. Create a group named `pts-admins` and add the people who should be admins.
4. Set these in `.env`:

```env
PTS_OIDC_ISSUER=https://auth.example.com/application/o/pts/
PTS_OIDC_CLIENT_ID=<client id>
PTS_OIDC_CLIENT_SECRET=<client secret>
PTS_OIDC_ADMIN_GROUP=pts-admins
```

The admin role is re-checked against the group at every sign-in. Once SSO works you can set `PTS_LOCAL_LOGIN_ENABLED=false` to hide the password form. Keep a bootstrap admin until then (`PTS_BOOTSTRAP_ADMIN_EMAIL` / `PTS_BOOTSTRAP_ADMIN_PASSWORD`, or `docker compose exec web pts create-admin you@example.com`). An SSO sign-in with the same email links to that account.

## Configuration

All settings are environment variables prefixed `PTS_` (see `src/pts/config.py` and `.env.example`).

| Variable | Default | Purpose |
|---|---|---|
| `PTS_MODE` | `server` | `server` (multi-user, login) or `local` (single user) |
| `PTS_SECRET_KEY` | none | Signs session cookies. Required in server mode. |
| `PTS_BASE_URL` | `http://localhost:8000` | Public URL, used for the SSO redirect and secure cookies |
| `PTS_DATABASE_URL` | SQLite | e.g. `postgresql+asyncpg://pts:pw@db/pts` |
| `PTS_REDIS_URL` | `redis://localhost:6379/0` | Job queue |
| `PTS_OIDC_*` | empty | SSO, see above |
| `PTS_LOCAL_LOGIN_ENABLED` | `true` | Show the email and password form |

## Privacy score, API tokens and two-factor login

- **Privacy score.** The Scans page shows a score from 0 to 100 (100 means nothing about you was found) and a chart of it over time. It counts each distinct finding once, from the latest result of each of your scans, weighted by severity (high 10, medium 4, low 1). Re-scan after a removal to see it go up. Also at `GET /api/score`.
- **Cleaned copies.** A file metadata scan has a *Download cleaned copy* button that returns the file with all metadata removed (needs ExifTool, which the Docker image includes).
- **API tokens.** Click your name at the bottom of the sidebar to open **Account**, then create a token for a script or the mobile app and send it as `Authorization: Bearer pts_…`. Tokens work only on `/api/…` routes, can be read-only, expire after 30, 90 or 365 days (or never), and are stored only as hashes.
- **Two-factor login.** Password users can turn on codes from an authenticator app on the Account page, with 10 one-time recovery codes. SSO users get two-factor from their identity provider. If someone loses their phone and their codes, an admin runs `pts reset-2fa their@email`.

## Data removal

The **Data removal** page sends deletion requests to data brokers for you. It emails GDPR, CCPA, US state law or PIPEDA requests from your own mailbox, fills in opt-out forms with a headless browser, reads replies over IMAP, opens confirmation links, and sends follow-ups when legal deadlines pass. Captchas, ID checks and phone checks show up as tasks on your to-do list. It starts in **dry-run mode**, so nothing is sent until you set `PTS_REMOVAL_DRY_RUN=false`. See [docs/removal.md](docs/removal.md) for setup.

Besides 29 hand-checked brokers, it can write to about 1,000 more companies (registered data brokers from California, Oregon and Texas, international brokers, apps and phone companies) and quotes the privacy law of where you live, for 55+ places. That company list, those laws and the letter wording come from [f\*ck_data_brokers.py](https://github.com/gary23w/f-ck_data_brokers) by gary23w.

## Team workspaces and PDF reports

**Team workspaces** let a company audit several people, such as its staff, and share the results. Create one under **Team workspaces**, add people with the emails and usernames to check (each one needs a recorded consent), and scan everyone in one click. Members are owners (manage members and settings), editors (add people and run scans) or viewers (read and download reports). Add members by the email they sign in with, before or after their first sign-in. Site admins can open every workspace. The workspace's purpose is stored with every scan in the audit log.

Every workspace has one **audit report** for everyone in it, as PDF, HTML, CSV or JSON: a cover page, a summary per person sorted by exposure, then each person's findings. Single scans also download as PDF. See [docs/teams.md](docs/teams.md).

## Monitoring and alerts

The **Monitoring** page re-runs scans on a schedule and tells you when something new shows up: a new account, a new breach, a people-search listing that came back after removal, a broker's reply or a new to-do. Alerts go to email, ntfy, Discord or Slack, and stay in the alert history. See [docs/monitoring.md](docs/monitoring.md).

## Architecture

```
src/pts/
  app.py            FastAPI app factory, session middleware, feature router mounting
  config.py         Settings (PTS_*)
  db.py             Async SQLAlchemy engine, Base, get_session
  models.py         User, ScanJob, AuditLog
  audit.py          audit.record(...)
  auth/             Password + OIDC login, current_user / require_admin, CSRF
  scanners/         Scanner interface (base.py) and scanner modules
  jobs/             arq queue, worker and job registry
  web/              HTML pages, templates and static files
  api.py            JSON API under /api
  removal/          Automated data removal requests
  teams/            Team workspaces: members, audited people, shared scans, audit reports
  reports.py        JSON, CSV and HTML exporters (reports_pdf.py: PDF)
  monitoring/       Scheduled scans, change alerts and notification channels
```

Built-in scanners (username discovery, OSINT harvesting, file metadata) are described in [docs/scanners.md](docs/scanners.md).

**Adding a scanner:** subclass `pts.scanners.base.Scanner`, decorate it with `@register`, and add the module to `SCANNER_MODULES`. The worker calls `await scanner.run(target, options)` and stores the returned `ScanResult`.

**Adding a feature package:** register its models in `pts.models._FEATURE_MODEL_MODULES`, its router in `pts.app.FEATURE_ROUTERS` (mounted at `/<feature>`), and its background jobs in `pts.jobs.registry`.

## Development

```bash
uv venv && . .venv/bin/activate
uv pip install -e '.[dev]'
pytest
ruff check .
```

## License

MIT

### Credits

* [f\*ck_data_brokers.py](https://github.com/gary23w/f-ck_data_brokers) by gary23w (MIT License): the company list, the privacy law texts, deadlines and complaint routes, the reply phrases, and the letter wording used by data removal. The files are vendored in `src/pts/removal/fdb/` with their license; see `UPSTREAM.md` there for the commit.

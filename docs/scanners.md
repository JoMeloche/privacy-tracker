# Scanner modules

All scanners live in `src/pts/scanners/`, register with `@register`, and implement
`async run(target: str, options: dict) -> ScanResult`. The worker stores
`result.model_dump(mode="json")`; `pts.reports.export(results, "json"|"csv"|"html")`
turns one or many results into a downloadable report, served at
`GET /scans/{id}/report.{html,csv,json}`.

| name | target | what it does |
|---|---|---|
| `username` | username | Checks 35 sites (developer, social, creative, gaming) for the username. Uses public JSON APIs where possible, detects rate limits and bot challenges and reports them as inconclusive rather than guessing. |
| `harvest` | domain | Subdomains from certificate transparency (crt.sh, CertSpotter fallback) with DNS resolution; A/AAAA/MX/NS/TXT/SOA/CAA/DMARC records; SPF/DMARC posture warnings; emails from SOA/DMARC records and the domain's own public pages (home, contact, about, security.txt...). Written from scratch, no theHarvester code. |
| `metadata` | file path | Runs ExifTool and flags GPS coordinates (high), author/owner names, device serials, local file paths, location names (medium), device/software (low). `strip_metadata()` writes a cleaned copy. |

## Options

Common: `timeout`, `concurrency`, `http_client` (inject an httpx client, used by tests).

- `username`: `sites` (list of site names), `tokens` (e.g. `{"GITHUB_TOKEN": "..."}`; env vars also work).
- `harvest`: `subdomains` / `emails` (set `False` to skip), `resolve_limit` (default 200),
  `include_external_emails`, `email_pages`, `dns_timeout`, `resolver` (inject for tests).
- `metadata`: `exiftool` (path; or env `PTS_EXIFTOOL`), `original_filename`, `include_all_tags`.

## Local use

`pytest` runs every scanner test offline (HTTP and DNS are mocked). The metadata test
needs ExifTool (`apt install libimage-exiftool-perl`, `brew install exiftool`).

## Notes

- Instagram, X, TikTok, Facebook and LinkedIn are not in the site list: they block
  unauthenticated checks, so results would be guesses.
- Inconclusive checks (rate limits, bot challenges, network errors) go to `errors`,
  never to findings, so the report doesn't claim accounts that may not exist.
- SPF/DMARC warnings are only raised when the DNS lookups actually answered.

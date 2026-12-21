# Scanner modules

All scanners live in `src/pts/scanners/`, register with `@register`, and implement
`async run(target: str, options: dict) -> ScanResult`. The worker stores
`result.model_dump(mode="json")`; `pts.reports.export(results, "json"|"csv"|"html")`
turns one or many results into a downloadable report, served at
`GET /scans/{id}/report.{html,csv,json}`.

| name | target | what it does |
|---|---|---|
| `username` | username | Checks 33 sites (developer, social, creative, gaming) for the username. Uses public JSON APIs where possible, detects rate limits and bot challenges and reports them as inconclusive rather than guessing. |
| `harvest` | domain | Subdomains from certificate transparency (crt.sh, CertSpotter fallback) with DNS resolution; A/AAAA/MX/NS/TXT/SOA/CAA/DMARC records; SPF/DMARC posture warnings; emails from SOA/DMARC records and the domain's own public pages (home, contact, about, security.txt...). Written from scratch, no theHarvester code. |
| `email` | email | Breaches (XposedOrNot, plus Have I Been Pwned with `PTS_HIBP_API_KEY`), Gravatar profile, published PGP key, public GitHub commits made with the address, and username discovery on the part before the @ (skipped for role addresses like info@). |
| `everything` | mixed text | One search for many inputs: emails, usernames, full names, home addresses, phone numbers and domains, one per line. Each line is detected and sent to the right checks. Full names are turned into likely usernames. Names, addresses and phones are searched on the web and results on people-search/data broker sites are flagged, with the removal catalog's broker id when known. Queries no search engine could answer come back as ready-made search links. |
| `metadata` | file path | Runs ExifTool and flags GPS coordinates (high), author/owner names, device serials, local file paths, location names (medium), device/software (low). `strip_metadata()` writes a cleaned copy. |
| `phone` | phone number | Offline details from libphonenumber (valid or not, country, area, original carrier, line type such as mobile/VoIP, time zone), then web searches for every common way of writing the number. Results on people-search sites become `people.listing` findings (so *Request removal* picks them up), plus caller-ID / spam report sites, public WhatsApp/Telegram links and other pages that print the number. |
| `leaks` | email, username or domain | Paste-site search (Pastebin, Rentry, JustPaste.it, paste.ee, Gist and ~15 others) through the web search engines below. The top pastes are downloaded to confirm the term is really there and to spot `term:password` lines (passwords are masked before they are stored). Public code search through grep.app, or GitHub code search with `PTS_GITHUB_TOKEN`. |
| `documents` | domain | "Dork" style searches for documents, spreadsheets, backups, logs and config files indexed under the domain, pages with words like "confidential", and open folder listings. Probes ~17 paths that should never be public (`/.env`, `/.git/config`, `backup.zip`, `dump.sql`, `phpinfo.php`, private keys...) and only reports them when the content looks like the real file. Flags private-sounding paths in `robots.txt`. With ExifTool, reads author/software metadata from the first 5 documents found. |
| `domainwatch` | domain | Domain monitoring. Look-alike domains (other TLDs, homoglyphs like rn/m and 0/o, typos, swapped or missing letters, hyphens, phishing words like `-login`) checked in DNS: a mail server is high severity, a website medium, registered-only low, and look-alikes on your own IPs are marked as probably yours. TLS certificates on the domain, www and new subdomains: expired, expiring within 7/30 days, or untrusted. New subdomains: first certificate in the last 30 days, or not in `known_subdomains`. Written from scratch, no dnstwist code. |

## Web search (SearXNG, bundled)

The name/address/phone check uses [SearXNG](https://github.com/searxng/searxng), a
metasearch engine that queries DuckDuckGo, Bing, Brave, Mojeek, Startpage and others.
It is bundled: the Docker image installs it into `/opt/searxng`, and whichever process
runs scans (the worker, or the app in local mode) starts it on demand on
`127.0.0.1` only. No second container and no API key.

- Single-machine install: run `pts setup-search` once (installs a pinned SearXNG into
  its own virtualenv under the data dir, so its dependencies never clash with the app's).
- Order of engines: `PTS_SEARCH_ENGINES` (default `searxng,brave,duckduckgo`). Brave is
  skipped without `PTS_BRAVE_API_KEY`. DuckDuckGo is scraped from its HTML page as a last
  resort (it has no API and shows captchas after a burst of queries).
- `PTS_SEARXNG_URL` uses an existing SearXNG instead (it must allow `format=json`).
- Only web-search engines are loaded (DuckDuckGo, Bing, Brave, Mojeek, Startpage, Qwant,
  Google) and plugins are off, so it starts in a few seconds without downloading extra
  data. A slow first start is never cut off: the next scan uses it once it is ready.
  The worker (or the local app) starts it as soon as it boots.
- Logs and generated settings: `<data dir>/searxng/` (`searxng.log` is rewritten on
  every start; error messages quote its last lines).
- SearXNG is AGPL-3.0 and is installed unmodified from upstream (pinned commit in
  `pts/search/embedded.py`).

## API keys

All optional, set in `.env`: `PTS_HIBP_API_KEY`, `PTS_GITHUB_TOKEN`, `PTS_REDDIT_CLIENT_ID` + `PTS_REDDIT_CLIENT_SECRET` (Reddit blocks checks without them), `PTS_BRAVE_API_KEY`.
They can also be passed per scan as options `brave_api_key`, `hibp_api_key`, `github_token`.

## Options

Common: `timeout`, `concurrency`, `http_client` (inject an httpx client, used by tests).

- `username`: `sites` (list of site names), `tokens` (e.g. `{"GITHUB_TOKEN": "..."}`; env vars also work).
- `harvest`: `subdomains` / `emails` (set `False` to skip), `resolve_limit` (default 200),
  `include_external_emails`, `email_pages`, `dns_timeout`, `resolver` (inject for tests).
- `phone`: `default_region` (for numbers without +country code, default `US`; North American numbers work either way), `web_search` (`False` for offline details only), `max_web_searches` (default 4).
- `leaks`: `pastes` / `code` (set `False` to skip), `max_fetch` (pastes downloaded to confirm, default 10).
- `documents`: `web_search` / `probe` / `metadata` (set `False` to skip), `max_metadata_docs` (default 5), `max_download_mb` (default 10).
- `domainwatch`: `lookalikes` / `certificates` / `subdomains` (set `False` to skip), `max_lookalikes` (default 400), `new_days` (default 30), `known_subdomains` (list; anything else is reported as new), `hosts` (extra hosts for the certificate check), `cert_limit` (default 12), `cert_warn_days` (default 30), `resolver` / `cert_fetcher` (inject for tests).
- `metadata`: `exiftool` (path; or env `PTS_EXIFTOOL`), `original_filename`, `include_all_tags`.

## Local use

`pytest` runs every scanner test offline (HTTP and DNS are mocked). The metadata test
needs ExifTool (`apt install libimage-exiftool-perl`, `brew install exiftool`).

## Notes

- Instagram, X, TikTok, Facebook, LinkedIn, PyPI and Patreon are not in the site list:
  they block scripted checks (login walls, bot challenges, Cloudflare), so results would
  be guesses. Reddit is checked only with API keys; Medium and Tumblr through their RSS
  feeds.
- Sites that couldn't answer are reported in one line per username, not one per site.
- Inconclusive checks (rate limits, bot challenges, network errors) go to `errors`,
  never to findings, so the report doesn't claim accounts that may not exist.
- SPF/DMARC warnings are only raised when the DNS lookups actually answered.

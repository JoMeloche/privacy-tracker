from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class RemovalSettings(BaseSettings):
    """Settings for the removal module, read from ``PTS_REMOVAL_*`` env vars."""

    model_config = SettingsConfigDict(env_prefix="PTS_REMOVAL_", env_file=".env", extra="ignore")

    # Safety switch. While true, emails go to an in-memory outbox and forms are
    # filled but never submitted. Must be set to false explicitly to send anything.
    dry_run: bool = True

    # Outgoing mail (your own mailbox; requests must come from an address you control
    # so brokers' replies and verification links reach you).
    smtp_host: str = "localhost"
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_security: str = Field("starttls", pattern="^(starttls|tls|none)$")
    smtp_timeout: float = 30.0
    from_address: str | None = None
    from_name: str | None = None
    bcc_self: bool = True

    # Users can set up their own mailbox under Data removal > Email settings. Those without
    # one use the server mailbox above, unless this is false.
    server_mailbox_fallback: bool = True
    # Let non-admin users point their mailbox at private/loopback addresses.
    allow_private_mail_hosts: bool = False

    # Incoming mail, polled to track replies. Leave imap_host empty to disable.
    imap_host: str | None = None
    imap_port: int = 993
    imap_username: str | None = None
    imap_password: SecretStr | None = None
    imap_folder: str = "INBOX"
    imap_lookback_days: int = 60

    # Open verification links that brokers email back, but only links on the
    # broker's own domains (see catalog ``domains``).
    auto_confirm_links: bool = True

    # Follow-ups.
    max_followups: int = 2
    followup_grace_days: int = 3

    # After a removal is confirmed, check the broker again this many days later (30 to 60
    # is when listings tend to come back). If the listing is back, the request reopens and
    # is sent again. Checks repeat at the same interval. Brokers with no public listings to
    # look for (marketing, B2B) are simply asked again after their recheck_days instead.
    verify_listings: bool = True
    verify_after_days: int = Field(45, ge=7, le=365)
    max_verifications_per_run: int = 40

    # Headless browser.
    browser_headless: bool = True
    browser_executable: str | None = None
    browser_timeout_ms: int = 30_000
    evidence_dir: str = "./data/removal-evidence"

    # Fernet key used to encrypt subject profiles (PII) at rest. Generate with
    # ``python -m pts.removal.cli genkey``.
    profile_key: SecretStr | None = None

    # Include the ~1,000 companies from f*ck_data_brokers.py (state registries, international
    # brokers, apps, phone companies). `python -m pts.removal.cli update-brokers` downloads a
    # newer list to fdb_brokers_file, which is used instead of the bundled one when present.
    include_fdb_brokers: bool = True
    fdb_brokers_file: str = "./data/removal/fdb-brokers.json"
    # Most emails sent per user per day; the rest go out automatically on the following days.
    # The default: each user can pick their own in Email settings (see limits.py). 0: no limit.
    max_emails_per_day: int = 10

    # Extra catalog file merged over the built-in one (e.g. imported CA registry).
    extra_catalog: str | None = None


@lru_cache
def get_settings() -> RemovalSettings:
    return RemovalSettings()

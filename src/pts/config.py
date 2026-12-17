"""Application settings, read from environment variables prefixed PTS_ (or a .env file)."""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PTS_", env_file=".env", extra="ignore")

    # "server" = multi-user hosted service, "local" = single-machine install.
    mode: Literal["server", "local"] = "server"
    base_url: str = "http://localhost:8000"
    secret_key: str = "change-me"  # signs session cookies; MUST be set in production

    database_url: str = "sqlite+aiosqlite:///./pts.db"
    redis_url: str = "redis://localhost:6379/0"
    data_dir: str = "./data"  # uploaded files for metadata scans
    max_upload_mb: int = 50

    # OIDC (Authentik). Leave issuer empty to disable SSO.
    oidc_issuer: str = ""  # e.g. https://auth.example.com/application/o/pts/
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid email profile"
    oidc_admin_group: str = "pts-admins"  # members of this group get the admin role
    oidc_display_name: str = "Authentik"

    # Built-in username/password login. Can be disabled once SSO works.
    local_login_enabled: bool = True
    bootstrap_admin_email: str = ""  # created on first start if no users exist
    bootstrap_admin_password: str = ""

    # Optional API keys for scanners. Scans work without them, with fewer sources.
    hibp_api_key: str = ""  # Have I Been Pwned (paid): breaches and pastes for an email
    github_token: str = ""  # raises GitHub's rate limits for username and email checks
    reddit_client_id: str = ""  # Reddit "script" app; Reddit blocks unauthenticated checks
    reddit_client_secret: str = ""
    brave_api_key: str = ""  # optional Brave Search API key, used when SearXNG can't answer

    # Web search for the name/address/phone check. SearXNG is bundled and runs inside
    # this app (`pts setup-search` installs it; the Docker image already has it).
    search_engines: str = "searxng,brave,duckduckgo"  # tried in this order
    searxng_embedded: bool = True
    searxng_url: str = ""  # use an existing SearXNG instance instead of the bundled one
    searxng_python: str = ""  # python of the SearXNG virtualenv; found automatically
    searxng_port: int = 0  # 0 = pick a free port on 127.0.0.1
    searxng_start_timeout: float = 90.0  # first start can be slow on small machines

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)

    @property
    def secure_cookies(self) -> bool:
        return self.base_url.startswith("https://")


@lru_cache
def get_settings() -> Settings:
    return Settings()

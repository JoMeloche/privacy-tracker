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

    # Mobile app and other API clients
    api_token_days: int = 30  # bearer tokens expire after this many days
    # Where the browser sign-in may hand a code back to. Comma-separated list.
    mobile_redirect_uris: str = "ptscanner://auth"

    @property
    def mobile_redirect_uri_list(self) -> list[str]:
        return [u.strip() for u in self.mobile_redirect_uris.split(",") if u.strip()]

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)

    @property
    def secure_cookies(self) -> bool:
        return self.base_url.startswith("https://")


@lru_cache
def get_settings() -> Settings:
    return Settings()

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class MonitoringSettings(BaseSettings):
    """Settings for scheduled scans and notifications, read from ``PTS_MONITOR_*``."""

    model_config = SettingsConfigDict(env_prefix="PTS_MONITOR_", env_file=".env", extra="ignore")

    # Scheduled scans each user may keep, and the shortest repeat they may choose.
    max_per_user: int = 20
    min_interval_days: int = 1
    # Most scheduled scans started per run of the scheduler (every 15 minutes).
    max_starts_per_run: int = 25

    # Let non-admin users send ntfy notifications to private or loopback addresses
    # (admins, and everyone in a single-machine install, always may).
    allow_private_hosts: bool = False
    # Alerts older than this are deleted from the history.
    keep_alerts_days: int = 180
    http_timeout: float = 15.0


@lru_cache
def get_settings() -> MonitoringSettings:
    return MonitoringSettings()

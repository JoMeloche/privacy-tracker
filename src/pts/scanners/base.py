"""The contract every scanner implements.

A scanner is an async callable registered by name. The job worker looks it up
in ``SCANNERS``, calls ``run(target, options)`` and stores the returned
``ScanResult`` (as JSON) on the ``ScanJob`` row.

To add a scanner:

    from pts.scanners.base import Finding, ScanResult, Scanner, register

    @register
    class UsernameScanner(Scanner):
        name = "username"
        title = "Social media discovery"
        target_kind = "username"

        async def run(self, target: str, options: dict) -> ScanResult:
            ...

and add its module to ``SCANNER_MODULES`` in ``pts.scanners.__init__``.
"""

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"


class Finding(BaseModel):
    category: str  # e.g. "account", "subdomain", "email", "gps", "metadata"
    title: str
    value: str
    severity: Severity = Severity.info
    source_url: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class ScanResult(BaseModel):
    scanner: str
    target: str
    started_at: datetime
    finished_at: datetime
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


TargetKind = Literal["username", "domain", "email", "file", "mixed", "phone", "term"]


class Scanner(ABC):
    name: ClassVar[str]
    title: ClassVar[str]
    description: ClassVar[str] = ""
    target_kind: ClassVar[TargetKind]

    @abstractmethod
    async def run(self, target: str, options: dict[str, Any]) -> ScanResult: ...

    @staticmethod
    def now() -> datetime:
        return datetime.now(UTC)


SCANNERS: dict[str, Scanner] = {}


def register(cls: type[Scanner]) -> type[Scanner]:
    if cls.name in SCANNERS:
        raise ValueError(f"scanner {cls.name!r} registered twice")
    SCANNERS[cls.name] = cls()
    return cls


def get_scanner(name: str) -> Scanner:
    try:
        return SCANNERS[name]
    except KeyError:
        raise KeyError(f"unknown scanner {name!r}") from None

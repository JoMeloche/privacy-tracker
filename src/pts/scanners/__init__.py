"""Scanner registry. Importing this package loads every scanner module."""

import importlib

from pts.scanners.base import (
    SCANNERS,
    Finding,
    Scanner,
    ScanResult,
    Severity,
    get_scanner,
    register,
)

# Scanner modules to load.
SCANNER_MODULES: list[str] = [
    "pts.scanners.echo",
    "pts.scanners.username",
    "pts.scanners.harvest",
    "pts.scanners.metadata",
    "pts.scanners.email",
    "pts.scanners.everything",
    "pts.scanners.phone",
    "pts.scanners.leaks",
    "pts.scanners.documents",
    "pts.scanners.domainwatch",
]

for _mod in SCANNER_MODULES:
    importlib.import_module(_mod)

__all__ = ["SCANNERS", "Finding", "ScanResult", "Scanner", "Severity", "get_scanner", "register"]

"""File metadata extraction via ExifTool, with privacy-focused classification.

The target is a server-side file path (the upload endpoint stores the file and
passes its path). ExifTool must be installed (`exiftool` on PATH, or set
options["exiftool"] / env PTS_EXIFTOOL).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

from pts.scanners.base import Finding, Scanner, ScanResult, Severity, register

# (category, title, severity) per tag name (group prefix stripped)
TAG_RULES: dict[str, tuple[str, str, Severity]] = {}


def _rule(category: str, title: str, severity: Severity, *tags: str) -> None:
    for t in tags:
        TAG_RULES[t.lower()] = (category, title, severity)


_rule(
    "metadata.identity",
    "Author / owner name",
    Severity.medium,
    "Artist",
    "Author",
    "Creator",
    "OwnerName",
    "CameraOwnerName",
    "By-line",
    "Writer-Editor",
    "LastModifiedBy",
    "Company",
    "Manager",
    "AuthorsPosition",
    "Credit",
    "Contact",
    "CreatorContactInfo",
    "Rights",
    "Copyright",
    "CopyrightNotice",
    "XPAuthor",
)
_rule(
    "metadata.device",
    "Device serial number",
    Severity.medium,
    "SerialNumber",
    "BodySerialNumber",
    "LensSerialNumber",
    "InternalSerialNumber",
    "CameraSerialNumber",
    "ImageUniqueID",
)
_rule("metadata.device", "Device", Severity.low, "Make", "Model", "LensModel", "HostComputer")
_rule(
    "metadata.software",
    "Software",
    Severity.low,
    "Software",
    "CreatorTool",
    "Producer",
    "Application",
    "AppVersion",
    "HistorySoftwareAgent",
)
_rule(
    "metadata.location",
    "Location name",
    Severity.medium,
    "City",
    "Country",
    "Country-PrimaryLocationName",
    "State",
    "Province-State",
    "Sub-location",
    "Location",
    "LocationCreated",
    "LocationShown",
)
_rule(
    "metadata.time",
    "Timestamp",
    Severity.info,
    "DateTimeOriginal",
    "CreateDate",
    "ModifyDate",
    "MetadataDate",
    "OffsetTimeOriginal",
)
_rule(
    "metadata.text",
    "Embedded text",
    Severity.info,
    "ImageDescription",
    "UserComment",
    "Comment",
    "Description",
    "Title",
    "Subject",
    "Keywords",
    "XPComment",
    "XPSubject",
    "XPKeywords",
    "Caption-Abstract",
    "Headline",
)
_rule(
    "metadata.preview",
    "Embedded preview image",
    Severity.low,
    "ThumbnailImage",
    "PreviewImage",
    "JpgFromRaw",
)

PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:Users|Documents and Settings)\\[^\\]+|/(?:Users|home)/[^/\s]+)"
)
SKIP_GROUPS = {"File", "System", "ExifTool", "Composite"}


def find_exiftool(options: dict[str, Any] | None = None) -> str | None:
    explicit = (options or {}).get("exiftool") or os.environ.get("PTS_EXIFTOOL")
    return explicit or shutil.which("exiftool")


async def read_metadata(path: str, exiftool: str, timeout: float = 60.0) -> dict[str, Any]:
    """Run ExifTool and return its JSON object for one file (keys are 'Group:Tag')."""
    proc = await asyncio.create_subprocess_exec(
        exiftool,
        "-json",
        "-G1",
        "-n",
        "-a",
        "-api",
        "largefilesupport=1",
        "-x",
        "Directory",
        "-x",
        "FileName",
        "-x",
        "SourceFile",
        os.path.abspath(path),  # absolute, so a name starting with "-" can't be read as an option
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        raise
    if proc.returncode not in (0, 1) or not out.strip():
        raise RuntimeError(
            err.decode(errors="replace").strip() or f"exiftool exited {proc.returncode}"
        )
    data = json.loads(out)
    return data[0] if data else {}


def _short(value: Any, limit: int = 300) -> str:
    if isinstance(value, str) and value.startswith("(Binary data"):
        return value.split(",")[0].lstrip("(") + ")"
    s = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def classify(meta: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    flat: dict[str, Any] = {}
    seen: set[tuple[str, str]] = set()
    for key, value in meta.items():
        group, _, tag = key.rpartition(":")
        flat.setdefault(tag.lower(), value)
        if group in SKIP_GROUPS or value in ("", None):
            continue
        rule = TAG_RULES.get(tag.lower())
        if (tag.lower(), _short(value)) in seen:
            continue  # same tag repeated in another group (e.g. EXIF and XMP)
        seen.add((tag.lower(), _short(value)))
        if rule:
            category, title, sev = rule
            findings.append(
                Finding(
                    category=category,
                    title=f"{title} ({tag})",
                    value=_short(value),
                    severity=sev,
                    source_url="exiftool",
                    raw={"tag": key},
                )
            )
        elif isinstance(value, str) and PATH_RE.search(value):
            findings.append(
                Finding(
                    category="metadata.path",
                    title=f"Local file path ({tag})",
                    value=_short(value),
                    severity=Severity.medium,
                    source_url="exiftool",
                    raw={"tag": key},
                )
            )

    # Composite GPS values are signed decimal degrees; raw EXIF ones need their Ref tags
    lat = meta.get("Composite:GPSLatitude", flat.get("gpslatitude"))
    lon = meta.get("Composite:GPSLongitude", flat.get("gpslongitude"))
    if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and (lat or lon):
        if "Composite:GPSLatitude" not in meta:
            if str(flat.get("gpslatituderef", "N")).upper().startswith("S") and lat > 0:
                lat = -lat
            if str(flat.get("gpslongituderef", "E")).upper().startswith("W") and lon > 0:
                lon = -lon
        findings.insert(
            0,
            Finding(
                category="metadata.gps",
                title="GPS coordinates",
                value=f"{lat:.6f}, {lon:.6f}",
                severity=Severity.high,
                source_url=f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=16/{lat:.6f}/{lon:.6f}",
                raw={"latitude": lat, "longitude": lon, "altitude": flat.get("gpsaltitude")},
            ),
        )
    return findings


async def strip_metadata(path: str, output: str, options: dict[str, Any] | None = None) -> None:
    """Write a copy of `path` to `output` with all writable metadata removed."""
    exiftool = find_exiftool(options)
    if not exiftool:
        raise RuntimeError("exiftool not found")
    proc = await asyncio.create_subprocess_exec(
        exiftool,
        "-all=",
        "-tagsfromfile",
        "@",
        "-icc_profile",
        "-orientation",
        "-o",
        os.path.abspath(output),
        os.path.abspath(path),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, err = await proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError(err.decode(errors="replace").strip())


@register
class MetadataScanner(Scanner):
    name = "metadata"
    title = "File metadata"
    description = "Find GPS, author, device and software metadata in images, PDFs and office files."
    target_kind = "file"

    async def run(self, target: str, options: dict[str, Any]) -> ScanResult:
        result = ScanResult(
            scanner=self.name,
            target=options.get("original_filename") or Path(target).name,
            started_at=self.now(),
            finished_at=self.now(),
        )
        exiftool = find_exiftool(options)
        try:
            if not exiftool:
                raise RuntimeError("exiftool is not installed on the server")
            if not Path(target).is_file():
                raise RuntimeError("file not found")
            meta = await read_metadata(target, exiftool, float(options.get("timeout", 60)))
        except (RuntimeError, TimeoutError, json.JSONDecodeError) as exc:
            result.errors.append(f"metadata: {exc or type(exc).__name__}")
            result.finished_at = self.now()
            return result

        result.findings = classify(meta)
        file_type = meta.get("File:FileType") or meta.get("File:MIMEType") or "unknown"
        risky = sum(f.severity in (Severity.medium, Severity.high) for f in result.findings)
        result.findings.append(
            Finding(
                category="summary",
                title=f"{file_type} file: {len(meta)} metadata tags",
                value=f"{risky} privacy-sensitive item(s)"
                if risky
                else "no sensitive metadata found",
                severity=Severity.info,
                source_url="exiftool",
                raw={
                    "tags": {k: _short(v, 500) for k, v in meta.items()}
                    if options.get("include_all_tags", True)
                    else {}
                },
            )
        )
        result.finished_at = self.now()
        return result

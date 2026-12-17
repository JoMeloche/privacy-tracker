import shutil
import struct
import subprocess
import zlib

import pytest

from pts.scanners import SCANNERS, Severity
from pts.scanners.metadata import classify, strip_metadata

needs_exiftool = pytest.mark.skipif(
    shutil.which("exiftool") is None, reason="exiftool not installed"
)


def tiny_png(path):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    raw = b"\x00\xff\x00\x00"
    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def test_classify_without_exiftool():
    meta = {
        "IFD0:Artist": "Jane Doe",
        "IFD0:Make": "Apple",
        "ExifIFD:BodySerialNumber": "ABC123",
        "GPS:GPSLatitude": 45.5,
        "GPS:GPSLatitudeRef": "N",
        "GPS:GPSLongitude": 73.56,
        "GPS:GPSLongitudeRef": "W",
        "XMP-xmpMM:DerivedFrom": "/Users/jane/Desktop/x.psd",
        "File:FileSize": 100,
    }
    f = classify(meta)
    assert f[0].category == "metadata.gps" and f[0].severity is Severity.high
    assert f[0].raw["longitude"] == -73.56
    cats = {x.category for x in f}
    assert {"metadata.identity", "metadata.device", "metadata.path"} <= cats
    assert not any("FileSize" in x.title for x in f)


@needs_exiftool
async def test_scan_real_file_and_strip(tmp_path):
    img = tmp_path / "photo.png"
    tiny_png(img)
    subprocess.run(
        [
            "exiftool",
            "-q",
            "-overwrite_original",
            "-XMP-dc:Creator=Jane Doe",
            "-XMP:GPSLatitude=45.5 N",
            "-XMP:GPSLongitude=73.56 W",
            str(img),
        ],
        check=True,
    )

    result = await SCANNERS["metadata"].run(str(img), {})
    assert not result.errors
    gps = [f for f in result.findings if f.category == "metadata.gps"]
    assert (
        gps
        and gps[0].raw["latitude"] == pytest.approx(45.5)
        and gps[0].raw["longitude"] == pytest.approx(-73.56)
    )
    assert any(f.value == "Jane Doe" for f in result.findings)
    assert result.findings[-1].category == "summary"

    clean = tmp_path / "clean.png"
    await strip_metadata(str(img), str(clean))
    cleaned = await SCANNERS["metadata"].run(str(clean), {})
    assert not any(f.severity in (Severity.medium, Severity.high) for f in cleaned.findings)


async def test_missing_file():
    result = await SCANNERS["metadata"].run("/nonexistent/file.jpg", {})
    assert result.errors and not result.findings

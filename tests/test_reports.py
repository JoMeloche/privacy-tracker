import csv
import io
import json
from datetime import UTC, datetime

import pytest

from pts import reports
from pts.scanners.base import Finding, ScanResult, Severity

T = {"started_at": datetime.now(UTC), "finished_at": datetime.now(UTC)}


def sample():
    return [
        ScanResult(
            scanner="username",
            target="alice",
            **T,
            findings=[
                Finding(
                    category="account",
                    title="Account on GitHub",
                    value="https://github.com/alice",
                    severity=Severity.low,
                    source_url="https://github.com/alice",
                )
            ],
        ),
        ScanResult(
            scanner="metadata",
            target="<img>.jpg",
            **T,
            errors=["note <b>"],
            findings=[
                Finding(
                    category="metadata.gps",
                    title="GPS",
                    value="=1+1",
                    severity=Severity.high,
                    source_url="javascript:alert(1)",
                )
            ],
        ),
    ]


def test_json():
    data = json.loads(reports.to_json(sample()))
    assert data["summary"] == {"info": 0, "low": 1, "medium": 0, "high": 1}
    assert len(data["results"]) == 2


def test_csv_escapes_formulas():
    rows = list(csv.reader(io.StringIO(reports.to_csv(sample()))))
    assert rows[0] == reports.CSV_FIELDS
    assert rows[2][6] == "'=1+1"


def test_html_escapes_and_links():
    page = reports.to_html(sample())
    assert "&lt;img&gt;.jpg" in page and "<img>" not in page and "note &lt;b&gt;" in page
    assert "href='https://github.com/alice'" in page
    assert "javascript:" not in page


def test_export_dispatch():
    body, mime = reports.export(sample()[0], "csv")
    assert mime == "text/csv" and "github" in body
    with pytest.raises(ValueError):
        reports.export(sample(), "pdf")


def test_report_download_route(make_client, run_jobs_inline):
    from conftest import login

    client = make_client()
    login(client)
    r = client.post("/api/scans", json={"scanner": "echo", "target": "jo", "purpose": "self audit"})
    job_id = r.json()["id"]
    page = client.get(f"/scans/{job_id}").text
    assert f"/scans/{job_id}/report.csv" in page

    csv_resp = client.get(f"/scans/{job_id}/report.csv")
    assert csv_resp.status_code == 200 and csv_resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in csv_resp.headers["content-disposition"] and ",jo," in csv_resp.text
    assert client.get(f"/scans/{job_id}/report.html").text.startswith("<!DOCTYPE html>")
    pdf = client.get(f"/scans/{job_id}/report.pdf")
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-")
    assert client.get(f"/scans/{job_id}/report.docx").status_code == 404

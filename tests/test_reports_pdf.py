from datetime import UTC, datetime

from pts import reports_pdf
from pts.scanners.base import Finding, ScanResult, Severity

T = {"started_at": datetime.now(UTC), "finished_at": datetime.now(UTC)}


def result(n=3, value="value"):
    return ScanResult(
        scanner="everything",
        target="alex\nalex@acme.test",
        **T,
        errors=["note <b> & co"],
        findings=[
            Finding(
                category="account",
                title=f"Account <{i}>",
                value=f"{value} {i}",
                severity=list(Severity)[i % 4],
                source_url="https://example.com/a?x=1&y=2" if i % 2 else "javascript:alert(1)",
                raw={"input": "alex"},
            )
            for i in range(n)
        ],
    )


def test_scan_pdf_handles_markup_and_unicode():
    pdf = reports_pdf.scan_pdf(result(value="Zoë 日本 <script>&amp; " + "x" * 600))
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")
    assert b"javascript:" not in pdf  # only http(s) links become PDF links


def test_audit_pdf_with_people_and_unscanned():
    sections = [
        reports_pdf.AuditSection("Alex Martin", [result()], [("Consent", "Signed form")]),
        reports_pdf.AuditSection("Nobody Scanned", [], [("Consent", "Recorded")]),
    ]
    pdf = reports_pdf.audit_pdf("Acme <staff>", sections, purpose="Review", generated_by="Jo")
    assert pdf.startswith(b"%PDF-")


def test_large_scan_is_capped(monkeypatch):
    monkeypatch.setattr(reports_pdf, "MAX_ROWS_PER_SECTION", 50)
    pdf = reports_pdf.scan_pdf(result(n=200))
    assert pdf.startswith(b"%PDF-")

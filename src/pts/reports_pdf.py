"""PDF reports, built with ReportLab.

``scan_pdf`` renders one or more scan results, like the HTML report.
``audit_pdf`` renders a team workspace audit: a cover page, a summary table with
one row per person, then each person's findings.
"""

from __future__ import annotations

import io
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from pts import __version__
from pts.reports import SEVERITY_ORDER, severity_counts
from pts.scanners.base import ScanResult, Severity

MEDIA_TYPE = "application/pdf"
MAX_ROWS_PER_SECTION = 1000  # keeps a huge scan from producing a 300 page file
MAX_VALUE_CHARS = 400

INK = colors.HexColor("#1d2433")
MUTED = colors.HexColor("#5b6576")
RULE = colors.HexColor("#dde2ea")
ZEBRA = colors.HexColor("#f6f7fa")
SEV_COLORS = {
    Severity.high: (colors.HexColor("#fde2e1"), colors.HexColor("#9b1c1c")),
    Severity.medium: (colors.HexColor("#fdf0d5"), colors.HexColor("#8a5300")),
    Severity.low: (colors.HexColor("#e3eefc"), colors.HexColor("#1e4f91")),
    Severity.info: (colors.HexColor("#eef0f3"), colors.HexColor("#4a5363")),
}

# Unicode TrueType fonts, first one found wins. ReportLab ships Bitstream Vera, which
# covers Western European text; DejaVu (installed on most Linux systems) covers far more.
_FONT_CANDIDATES = [
    (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ),
    ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
    ("/Library/Fonts/Arial Unicode.ttf", "/Library/Fonts/Arial Unicode.ttf"),
    ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
]


@lru_cache(maxsize=1)
def _fonts() -> tuple[str, str]:
    import reportlab

    bundled = Path(reportlab.__file__).parent / "fonts"
    candidates = [*_FONT_CANDIDATES, (str(bundled / "Vera.ttf"), str(bundled / "VeraBd.ttf"))]
    for regular, bold in candidates:
        if Path(regular).is_file() and Path(bold).is_file():
            try:
                pdfmetrics.registerFont(TTFont("PTS", regular))
                pdfmetrics.registerFont(TTFont("PTS-Bold", bold))
                pdfmetrics.registerFontFamily("PTS", normal="PTS", bold="PTS-Bold")
                return "PTS", "PTS-Bold"
            except Exception:  # noqa: BLE001  (a broken font file: try the next one)
                continue
    return "Helvetica", "Helvetica-Bold"


@lru_cache(maxsize=1)
def _styles() -> dict[str, ParagraphStyle]:
    regular, bold = _fonts()
    base = getSampleStyleSheet()["Normal"]

    def style(name, **kw):
        kw.setdefault("fontName", regular)
        kw.setdefault("textColor", INK)
        return ParagraphStyle(name, parent=base, **kw)

    return {
        "title": style("title", fontName=bold, fontSize=22, leading=27, spaceAfter=4),
        "h1": style("h1", fontName=bold, fontSize=15, leading=19, spaceBefore=10, spaceAfter=3),
        "h2": style("h2", fontName=bold, fontSize=11.5, leading=15, spaceBefore=8, spaceAfter=2),
        "body": style("body", fontSize=9.5, leading=13),
        "muted": style("muted", fontSize=8.5, leading=11.5, textColor=MUTED),
        "cell": style("cell", fontSize=8, leading=10, alignment=TA_LEFT),
        "cellb": style("cellb", fontName=bold, fontSize=8, leading=10),
        "th": style("th", fontName=bold, fontSize=7.5, leading=9.5, textColor=MUTED),
        "note": style("note", fontSize=8.5, leading=11.5, textColor=colors.HexColor("#7a4b00")),
    }


def _p(text: object, style: str = "body") -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "")), _styles()[style])


def _value_cell(value: str, url: str | None) -> Paragraph:
    text = value if len(value) <= MAX_VALUE_CHARS else value[: MAX_VALUE_CHARS - 1] + "…"
    # break long tokens (URLs, hashes) so table cells wrap instead of overflowing
    safe = escape(text).replace("/", "/\u200b").replace("&amp;", "&amp;\u200b")
    if url and url.startswith(("https://", "http://")):
        safe = f'<link href="{escape(url, {chr(34): "&quot;"})}" color="#1e4f91">{safe}</link>'
    return Paragraph(safe, _styles()["cell"])


def _sev_cell(sev: Severity) -> Paragraph:
    bg, fg = SEV_COLORS[sev]
    return Paragraph(
        f'<font color="{fg.hexval().replace("0x", "#")}">{sev.value.upper()}</font>',
        _styles()["cellb"],
    )


def _chips(counts: dict[str, int]) -> Table:
    cells = [
        [
            Paragraph(
                f'<font size="15">{counts[s.value]}</font><br/>'
                f'<font size="7" color="{SEV_COLORS[s][1].hexval().replace("0x", "#")}">'
                f"{s.value.upper()}</font>",
                _styles()["cellb"],
            )
            for s in (Severity.high, Severity.medium, Severity.low, Severity.info)
        ]
    ]
    t = Table(cells, colWidths=[30 * mm] * 4, rowHeights=[15 * mm], hAlign="LEFT")
    style = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 8)]
    for i, s in enumerate((Severity.high, Severity.medium, Severity.low, Severity.info)):
        style.append(("BACKGROUND", (i, 0), (i, 0), SEV_COLORS[s][0]))
    t.setStyle(TableStyle(style))
    return t


def _grid(rows: list[list], widths: Sequence[float], sev_col: int | None = None) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1, hAlign="LEFT")
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, RULE),
        ("LINEBELOW", (0, 1), (-1, -1), 0.3, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    for i in range(2, len(rows), 2):
        style.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
    t.setStyle(TableStyle(style))
    return t


def _findings_table(results: list[ScanResult], width: float) -> list:
    """Findings of several results in one table, highest severity first."""
    findings = [(f, r) for r in results for f in r.findings if f.category != "summary"]
    if not findings:
        return [_p("Nothing found.", "muted")]
    findings.sort(key=lambda fr: (SEVERITY_ORDER[fr[0].severity], fr[0].category, fr[0].value))
    multi = len(results) > 1 or any(r.scanner == "everything" for r in results)
    head = ["Severity", "Category", "Finding", "Value"]
    widths = [20 * mm, 30 * mm, 46 * mm]
    if multi:
        head.insert(1, "Input")
        widths.insert(1, 28 * mm)
    widths.append(width - sum(widths))
    rows: list[list] = [[_p(h.upper(), "th") for h in head]]
    for f, _r in findings[:MAX_ROWS_PER_SECTION]:
        row = [
            _sev_cell(f.severity),
            _p(f.category, "cell"),
            _p(f.title, "cell"),
            _value_cell(f.value, f.source_url),
        ]
        if multi:
            row.insert(1, _p(f.raw.get("input", ""), "cell"))
        rows.append(row)
    out: list = [_grid(rows, widths)]
    if len(findings) > MAX_ROWS_PER_SECTION:
        out.append(
            _p(
                f"Showing the first {MAX_ROWS_PER_SECTION} of {len(findings)} findings. "
                "Download the CSV or JSON report for all of them.",
                "note",
            )
        )
    return out


def _notes(results: list[ScanResult]) -> list:
    errors = [e for r in results for e in r.errors]
    if not errors:
        return []
    shown = errors[:20]
    more = f" (and {len(errors) - 20} more)" if len(errors) > 20 else ""
    return [_p("Notes: " + "; ".join(shown) + more, "note"), Spacer(0, 2 * mm)]


def _finding_count(results: Iterable[ScanResult]) -> dict[str, int]:
    counts = severity_counts(
        [
            r.model_copy(update={"findings": [f for f in r.findings if f.category != "summary"]})
            for r in results
        ]
    )
    counts["total"] = sum(counts.values())
    return counts


def _build(story: list, title: str, footer: str) -> bytes:
    buf = io.BytesIO()
    regular, _ = _fonts()

    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setFont(regular, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(doc.leftMargin, 10 * mm, footer)
        canvas.drawRightString(A4[0] - doc.rightMargin, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
        title=title,
        author="Privacy Trace Scanner",
        creator=f"Privacy Trace Scanner {__version__}",
    )
    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return buf.getvalue()


def _width() -> float:
    return A4[0] - 30 * mm


def _now() -> str:
    return f"{datetime.now(UTC):%Y-%m-%d %H:%M} UTC"


def scan_pdf(
    results: ScanResult | Iterable[ScanResult], title: str = "Privacy Trace Scanner report"
) -> bytes:
    items = [results] if isinstance(results, ScanResult) else list(results)
    story: list = [
        _p(title, "title"),
        _p(f"Generated {_now()} · {len(items)} scan(s)", "muted"),
        Spacer(0, 4 * mm),
        _chips(_finding_count(items)),
    ]
    for r in items:
        story += [
            _p(f"{r.scanner}: {r.target}", "h1"),
            _p(
                f"{r.finished_at:%Y-%m-%d %H:%M} UTC · "
                f"{sum(f.category != 'summary' for f in r.findings)} finding(s)",
                "muted",
            ),
            Spacer(0, 2 * mm),
            *_notes([r]),
            *_findings_table([r], _width()),
        ]
    return _build(story, title, f"{title} · Confidential")


@dataclass
class AuditSection:
    """One person (or the leftover scans) in a workspace audit."""

    title: str
    results: list[ScanResult] = field(default_factory=list)
    details: list[tuple[str, str]] = field(default_factory=list)  # shown under the heading


def audit_pdf(
    workspace: str,
    sections: list[AuditSection],
    *,
    purpose: str = "",
    generated_by: str = "",
    scope_note: str = "",
) -> bytes:
    title = f"Privacy audit: {workspace}"
    width = _width()
    all_results = [r for s in sections for r in s.results]
    totals = _finding_count(all_results)
    scanned = [s for s in sections if s.results]

    cover = [
        _p("Privacy audit report", "muted"),
        _p(workspace, "title"),
        Spacer(0, 2 * mm),
    ]
    meta = [("Generated", _now())]
    if generated_by:
        meta.append(("Generated by", generated_by))
    if purpose:
        meta.append(("Purpose", purpose))
    meta += [
        ("People", f"{len([s for s in sections if s.details])} in scope, {len(scanned)} scanned"),
        ("Scans", str(len(all_results))),
    ]
    if scope_note:
        meta.append(("Scope", scope_note))
    cover.append(
        Table(
            [[_p(k, "muted"), _p(v)] for k, v in meta],
            colWidths=[32 * mm, width - 32 * mm],
            style=TableStyle(
                [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]
            ),
        )
    )
    cover += [Spacer(0, 5 * mm), _p("Findings across everyone", "h2"), _chips(totals)]

    # summary: one row per person, most exposed first
    rows: list[list] = [
        [_p(h, "th") for h in ("PERSON", "LAST SCAN", "HIGH", "MEDIUM", "LOW", "INFO", "TOTAL")]
    ]
    ranked = sorted(
        sections,
        key=lambda s: (
            -_finding_count(s.results)["high"],
            -_finding_count(s.results)["total"],
            s.title.lower(),
        ),
    )
    for s in ranked:
        c = _finding_count(s.results)
        last = max((r.finished_at for r in s.results), default=None)
        rows.append(
            [
                _p(s.title, "cell"),
                _p(f"{last:%Y-%m-%d}" if last else "not scanned", "cell"),
                *(
                    _p(c[k], "cellb" if k == "high" and c[k] else "cell")
                    for k in ("high", "medium", "low", "info", "total")
                ),
            ]
        )
    num = 17 * mm
    summary = [
        Spacer(0, 5 * mm),
        _p("Summary by person", "h2"),
        _grid(rows, [width - 25 * mm - 5 * num, 25 * mm, num, num, num, num, num]),
        Spacer(0, 3 * mm),
        _p(
            "High: data that enables account takeover, stalking or fraud (passwords in "
            "breaches, home address, GPS). Medium: personal details on people-search sites "
            "and breaches without passwords. Low: public accounts and listings. Info: context.",
            "muted",
        ),
    ]
    story = [*cover, *summary]

    for s in sections:
        story.append(PageBreak())
        head = [_p(s.title, "h1")]
        if s.details:
            head.append(
                Table(
                    [[_p(k, "muted"), _p(v, "muted")] for k, v in s.details],
                    colWidths=[32 * mm, width - 32 * mm],
                    style=TableStyle(
                        [
                            ("LEFTPADDING", (0, 0), (-1, -1), 0),
                            ("TOPPADDING", (0, 0), (-1, -1), 1),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                        ]
                    ),
                )
            )
        if not s.results:
            story += [
                *head,
                Spacer(0, 2 * mm),
                _p("No finished scan for this person yet.", "muted"),
            ]
            continue
        head += [Spacer(0, 2 * mm), _chips(_finding_count(s.results)), Spacer(0, 3 * mm)]
        story.append(KeepTogether(head))
        story += _notes(s.results)
        story += _findings_table(s.results, width)

    return _build(story, title, f"{title} · Confidential: contains personal data")

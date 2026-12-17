"""Report exporters: JSON, CSV and a self-contained HTML page.

Every exporter accepts one ScanResult or a list of them, so the dashboard can
export a single scan or everything for a target in one report.
"""

from __future__ import annotations

import csv
import html
import io
import json
from collections.abc import Iterable
from datetime import UTC, datetime

from pts.scanners.base import ScanResult, Severity

SEVERITY_ORDER = {Severity.high: 0, Severity.medium: 1, Severity.low: 2, Severity.info: 3}
FORMATS = {"json": "application/json", "csv": "text/csv", "html": "text/html"}


def _as_list(results: ScanResult | Iterable[ScanResult]) -> list[ScanResult]:
    return [results] if isinstance(results, ScanResult) else list(results)


def severity_counts(results: ScanResult | Iterable[ScanResult]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for r in _as_list(results):
        for f in r.findings:
            counts[f.severity.value] += 1
    return counts


def to_json(results: ScanResult | Iterable[ScanResult]) -> str:
    items = _as_list(results)
    return json.dumps(
        {
            "generated_at": datetime.now(UTC).isoformat(),
            "summary": severity_counts(items),
            "results": [r.model_dump(mode="json") for r in items],
        },
        indent=2,
        ensure_ascii=False,
    )


CSV_FIELDS = ["scanner", "target", "input", "severity", "category", "title", "value", "source_url"]


def _csv_safe(value: str) -> str:
    # stop spreadsheet apps from running formulas found in scanned data
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def to_csv(results: ScanResult | Iterable[ScanResult]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_FIELDS)
    for r in _as_list(results):
        for f in r.findings:
            w.writerow(
                [
                    _csv_safe(str(x or ""))
                    for x in (
                        r.scanner,
                        r.target,
                        f.raw.get("input", ""),
                        f.severity.value,
                        f.category,
                        f.title,
                        f.value,
                        f.source_url,
                    )
                ]
            )
    return buf.getvalue()


_CSS = """
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;
max-width:1100px;color:#1d2433;padding:0 1rem}
h1{font-size:1.6rem;margin-bottom:.2rem}
h2{margin-top:2.2rem;border-bottom:1px solid #dde2ea;padding-bottom:.3rem}
.muted{color:#5b6576}
.chips{display:flex;gap:.6rem;margin:1rem 0}
.chip{border-radius:6px;padding:.4rem .8rem;background:#f1f3f7}
.chip b{font-size:1.2rem;display:block}
table{border-collapse:collapse;width:100%;margin-top:.6rem}
th,td{text-align:left;padding:.45rem .5rem;border-bottom:1px solid #eceff4;vertical-align:top}
th{font-size:.8rem;text-transform:uppercase;letter-spacing:.03em;color:#5b6576}
td.v{word-break:break-all;font-family:ui-monospace,Menlo,monospace;font-size:.85rem}
.sev{font-size:.75rem;font-weight:600;border-radius:4px;padding:.1rem .45rem;
text-transform:uppercase}
.high{background:#fde2e1;color:#9b1c1c}
.medium{background:#fdf0d5;color:#8a5300}
.low{background:#e3eefc;color:#1e4f91}
.info{background:#eef0f3;color:#4a5363}
.errors{background:#fff7e6;border-left:3px solid #e0a030;padding:.5rem .8rem;margin-top:.8rem}
"""


def to_html(
    results: ScanResult | Iterable[ScanResult], title: str = "Privacy Trace Scanner report"
) -> str:
    items = _as_list(results)
    e = html.escape
    counts = severity_counts(items)
    parts = [
        f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>{e(title)}</title>",
        "<meta name=viewport content='width=device-width,initial-scale=1'>",
        f"<style>{_CSS}</style></head><body>",
        f"<h1>{e(title)}</h1><div class=muted>Generated {datetime.now(UTC):%Y-%m-%d %H:%M} UTC"
        f" · {len(items)} scan(s)</div><div class=chips>",
        *(
            f"<div class=chip><b>{counts[s.value]}</b>"
            f"<span class='sev {s.value}'>{s.value}</span></div>"
            for s in Severity
        ),
        "</div>",
    ]
    for r in items:
        when = r.finished_at
        parts.append(
            f"<h2>{e(r.scanner)}: {e(r.target)}</h2><div class=muted>{when:%Y-%m-%d %H:%M} UTC"
            f" · {len(r.findings)} finding(s)</div>"
        )
        if r.errors:
            parts.append(
                "<div class=errors><b>Notes</b><ul>"
                + "".join(f"<li>{e(x)}</li>" for x in r.errors)
                + "</ul></div>"
            )
        parts.append(
            "<table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Value</th></tr>"
        )
        for f in sorted(
            r.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.category, f.value)
        ):
            value = e(f.value)
            if f.source_url and f.source_url.startswith(("https://", "http://")):
                value = (
                    f"<a href='{e(f.source_url, quote=True)}' rel='noopener noreferrer'>{value}</a>"
                )
            parts.append(
                f"<tr><td><span class='sev {f.severity.value}'>{f.severity.value}</span></td>"
                f"<td>{e(f.category)}</td><td>{e(f.title)}</td><td class=v>{value}</td></tr>"
            )
        parts.append("</table>")
    parts.append("</body></html>")
    return "".join(parts)


def export(results: ScanResult | Iterable[ScanResult], fmt: str) -> tuple[str, str]:
    """Return (body, media type) for fmt in json|csv|html."""
    fmt = fmt.lower()
    if fmt not in FORMATS:
        raise ValueError(f"unknown format {fmt!r}; use one of {sorted(FORMATS)}")
    body = {"json": to_json, "csv": to_csv, "html": to_html}[fmt](results)
    return body, FORMATS[fmt]

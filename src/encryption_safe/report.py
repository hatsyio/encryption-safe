import csv
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from html import escape
from pathlib import Path

from encryption_safe.rating import CHECK_LABELS, INFORMATIONAL_CHECKS, Check, Color
from encryption_safe.scanner import DomainReport

_SEVERITY = {Color.RED: 0, Color.GREY: 1, Color.YELLOW: 2, Color.GREEN: 3}
_COLOR_TEXT = {
    Color.GREEN: "Good",
    Color.YELLOW: "Partial",
    Color.RED: "Bad",
    Color.GREY: "Not measured",
}


def sort_reports(reports: Sequence[DomainReport]) -> list[DomainReport]:
    return sorted(
        reports,
        key=lambda r: (r.target.sector, _SEVERITY[r.overall], r.target.organization.lower()),
    )


def write_csv(reports: Sequence[DomainReport], path: Path) -> None:
    header = ["sector", "organization", "host", "overall", "scanned_at"]
    for check in Check:
        header += [f"{check.value}_color", f"{check.value}_summary", f"{check.value}_detail"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        for report in sort_reports(reports):
            row = [
                report.target.sector,
                report.target.organization,
                report.target.host,
                report.overall.value,
                report.scanned_at.isoformat(),
            ]
            for check in Check:
                result = report.result(check)
                row += [result.color.value, result.summary, result.detail]
            writer.writerow(row)


def render_html(reports: Sequence[DomainReport], generated_at: datetime | None = None) -> str:
    generated = (generated_at or datetime.now(UTC)).strftime("%Y-%m-%d %H:%M UTC")
    totals = Counter(r.overall for r in reports)
    summary = "".join(
        f'<span class="pill {c.value}">{_COLOR_TEXT[c]}: {totals.get(c, 0)}</span>'
        for c in (Color.GREEN, Color.YELLOW, Color.RED, Color.GREY)
    )
    head_cells = "".join(
        f"<th{' class=info' if c in INFORMATIONAL_CHECKS else ''}>{escape(CHECK_LABELS[c])}"
        f"{'*' if c in INFORMATIONAL_CHECKS else ''}</th>"
        for c in Check
    )

    rows: list[str] = []
    current_sector = None
    for report in sort_reports(reports):
        if report.target.sector != current_sector:
            current_sector = report.target.sector
            span = 3 + len(Check)
            rows.append(
                f'<tr class="sector"><th colspan="{span}">{escape(current_sector)}</th></tr>'
            )
        cells = "".join(_cell(report, check) for check in Check)
        rows.append(
            "<tr>"
            f"<td>{escape(report.target.organization)}</td>"
            f'<td class="host">{escape(report.target.host)}</td>'
            f'<td class="cell {report.overall.value} overall">'
            f'<span class="dot"></span>{_COLOR_TEXT[report.overall]}</td>'
            f"{cells}</tr>"
        )

    return _PAGE.format(
        generated=escape(generated),
        count=len(reports),
        summary=summary,
        head_cells=head_cells,
        rows="\n".join(rows),
    )


def write_html(reports: Sequence[DomainReport], path: Path) -> None:
    path.write_text(render_html(reports), encoding="utf-8")


def _cell(report: DomainReport, check: Check) -> str:
    result = report.result(check)
    return (
        f'<td class="cell {result.color.value}" title="{escape(result.detail)}">'
        f'<span class="dot"></span>{escape(result.summary)}'
        f'<div class="detail">{escape(result.detail)}</div></td>'
    )


_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>encryption-safe: TLS authentication of Spanish public services</title>
<style>
  :root {{
    --green: #1a7f37; --green-bg: #dafbe1;
    --yellow: #9a6700; --yellow-bg: #fff8c5;
    --red: #cf222e; --red-bg: #ffebe9;
    --grey: #59636e; --grey-bg: #eff2f5;
    --border: #d1d9e0; --text: #1f2328; --muted: #59636e;
  }}
  body {{ font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--text);
         margin: 2rem; }}
  h1 {{ font-size: 1.4rem; margin: 0 0 .25rem; }}
  p.meta {{ color: var(--muted); margin: 0 0 1rem; }}
  .pill {{ display: inline-block; padding: .15rem .6rem; border-radius: 999px; margin-right: .4rem;
           font-weight: 600; }}
  .pill.green {{ background: var(--green-bg); color: var(--green); }}
  .pill.yellow {{ background: var(--yellow-bg); color: var(--yellow); }}
  .pill.red {{ background: var(--red-bg); color: var(--red); }}
  .pill.grey {{ background: var(--grey-bg); color: var(--grey); }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
  th, td {{ border-bottom: 1px solid var(--border); padding: .45rem .6rem; text-align: left;
            vertical-align: top; }}
  thead th {{ position: sticky; top: 0; background: #fff; font-size: .8rem;
              text-transform: uppercase; letter-spacing: .03em; color: var(--muted); }}
  thead th.info {{ font-style: italic; }}
  tr.sector th {{ background: #f6f8fa; font-size: .95rem; padding-top: .8rem; }}
  td.host {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85rem; }}
  td.cell {{ font-weight: 600; white-space: nowrap; }}
  td.overall {{ font-size: .95rem; }}
  .dot {{ display: inline-block; width: .7rem; height: .7rem; border-radius: 50%;
          margin-right: .4rem; vertical-align: -.05rem; }}
  .green .dot {{ background: var(--green); }} td.green {{ color: var(--green); }}
  .yellow .dot {{ background: #d4a72c; }} td.yellow {{ color: var(--yellow); }}
  .red .dot {{ background: var(--red); }} td.red {{ color: var(--red); }}
  .grey .dot {{ background: var(--grey); }} td.grey {{ color: var(--grey); }}
  .detail {{ display: none; }}
  @media print {{ .detail {{ display: block; font-weight: 400; white-space: normal;
                             color: var(--muted); font-size: .75rem; }} }}
  section.legend {{ margin-top: 1.5rem; color: var(--muted); max-width: 60rem; }}
</style>
</head>
<body>
<h1>How Spanish public services prove their identity over TLS</h1>
<p class="meta">{count} hosts &middot; generated {generated} &middot;
hover a cell for the reason &middot; <a href="report.csv">download CSV</a> &middot;
<a href="https://github.com/hatsyio/encryption-safe#how-to-read-the-colors">methodology</a></p>
<div>{summary}</div>
<table>
<thead><tr><th>Organization</th><th>Host</th><th>Overall</th>{head_cells}</tr></thead>
<tbody>
{rows}
</tbody>
</table>
<section class="legend">
<p><strong>Overall</strong> counts what the site operator can act on today: a valid certificate
chain, the weakest key in that chain, modern TLS versions, enforced HTTPS with HSTS, a CAA record,
and post-quantum key exchange. Red if any of these is bad, grey if one could not be measured,
green if all are good, yellow otherwise.</p>
<p><strong>Key baseline</strong> (since 2026-12-03): green needs every certificate in the chain at
RSA 3072, P-384 or stronger, following NSA advisory PP-26-4956 "Immediate Actions to Push Toward
Post-Quantum" (December 2026). RSA-2048, P-256 and EdDSA are yellow.</p>
<p><strong>*</strong> Post-quantum authentication is shown for tracking and excluded from the
overall color. Public CAs do not issue ML-DSA certificates yet, so no site can have it today.</p>
<p>Scope: only what any visitor can observe from outside. Back-end systems, payment networks and
customer login methods are not measured.</p>
</section>
</body>
</html>
"""

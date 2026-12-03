import csv
from datetime import UTC, datetime
from pathlib import Path

from encryption_safe.domains import Target
from encryption_safe.rating import Check, CheckResult, Color
from encryption_safe.report import render_html, sort_reports, write_csv
from encryption_safe.scanner import DomainReport

NOW = datetime(2026, 12, 3, tzinfo=UTC)


def report(org: str, sector: str, overall: Color, summary: str = "ok") -> DomainReport:
    checks = tuple(CheckResult(c, overall, summary, f"{c.value} detail") for c in Check)
    return DomainReport(Target(sector, org, f"{org.lower()}.es", "test"), checks, overall, NOW)


def test_sorts_by_sector_then_severity() -> None:
    reports = [
        report("A", "Energy", Color.GREEN),
        report("B", "Banking", Color.YELLOW),
        report("C", "Banking", Color.RED),
    ]
    assert [r.target.organization for r in sort_reports(reports)] == ["C", "B", "A"]


def test_html_escapes_untrusted_text() -> None:
    html = render_html([report("<script>x</script>", "Banking", Color.RED, '"><img>')], NOW)
    assert "<script>x" not in html
    assert "&lt;script&gt;" in html
    assert '"><img>' not in html
    assert "2026-12-03 00:00 UTC" in html
    assert 'href="report.csv"' in html  # sits next to report.html locally and on GitHub Pages


def test_csv_has_one_row_per_host_and_all_checks(tmp_path: Path) -> None:
    path = tmp_path / "report.csv"
    write_csv([report("A", "Energy", Color.GREEN), report("B", "Banking", Color.RED)], path)
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    assert [r["host"] for r in rows] == ["b.es", "a.es"]
    assert rows[0]["overall"] == "red"
    assert rows[0]["pq_kex_detail"] == "pq_kex detail"

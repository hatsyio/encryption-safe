import argparse
import logging
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from encryption_safe.config import load_config, require_openssl
from encryption_safe.domains import load_targets
from encryption_safe.errors import EncryptionSafeError
from encryption_safe.logging_setup import configure_logging
from encryption_safe.report import write_csv, write_html
from encryption_safe.scanner import scan_all

log = logging.getLogger("encryption_safe")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="encryption-safe",
        description="Rate how public services authenticate themselves over TLS.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="probe every host in the domain list and write reports")
    scan.add_argument("--domains", type=Path, default=Path("domains.csv"), help="CSV domain list")
    scan.add_argument("--out", type=Path, default=Path("reports"), help="output directory")
    scan.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="HOST",
        help="scan only this host from the list (repeatable)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    configure_logging()
    args = build_parser().parse_args(argv)
    try:
        return _scan(args.domains, args.out, args.only)
    except EncryptionSafeError as exc:
        log.error("aborted", extra={"error": str(exc)})
        return 2


def _scan(domains: Path, out: Path, only: list[str]) -> int:
    config = load_config()
    openssl_version = require_openssl()
    targets = load_targets(domains)
    if only:
        wanted = {host.lower() for host in only}
        unknown = wanted - {t.host for t in targets}
        if unknown:
            raise EncryptionSafeError(
                f"--only hosts not in {domains}: {', '.join(sorted(unknown))}"
            )
        targets = [t for t in targets if t.host in wanted]

    log.info(
        "scan started",
        extra={
            "hosts": len(targets),
            "openssl": openssl_version,
            "timeout_s": config.timeout_seconds,
        },
    )
    reports = scan_all(targets, config)

    out.mkdir(parents=True, exist_ok=True)
    write_csv(reports, out / "report.csv")
    write_html(reports, out / "report.html")
    totals = Counter(r.overall.value for r in reports)
    log.info("scan finished", extra={"out": str(out), **totals})
    return 0


if __name__ == "__main__":
    sys.exit(main())

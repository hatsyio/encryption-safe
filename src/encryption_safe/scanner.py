import logging
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from encryption_safe import rating
from encryption_safe.config import Config
from encryption_safe.domains import Target
from encryption_safe.errors import ProbeError
from encryption_safe.probes.caa import probe_caa
from encryption_safe.probes.chain import probe_chain
from encryption_safe.probes.handshake import probe_pq_kex, probe_protocols
from encryption_safe.probes.https import probe_https
from encryption_safe.rating import Check, CheckResult, Color

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class DomainReport:
    target: Target
    checks: tuple[CheckResult, ...]
    overall: Color
    scanned_at: datetime

    def result(self, check: Check) -> CheckResult:
        return next(r for r in self.checks if r.check == check)


def scan_target(target: Target, config: Config) -> DomainReport:
    host, timeout = target.host, config.timeout_seconds
    results: list[CheckResult] = []

    try:
        chain = probe_chain(host, timeout)
    except ProbeError as exc:
        _log_failure(host, "chain", exc)
        results += [
            rating.unmeasured(c, exc) for c in (Check.CERTIFICATE, Check.KEY, Check.PQ_AUTH)
        ]
    else:
        results += [
            rating.rate_certificate(chain),
            rating.rate_key(chain),
            rating.rate_pq_auth(chain),
        ]

    results.append(_measure(host, timeout, Check.PROTOCOLS, probe_protocols, rating.rate_protocols))
    results.append(_measure(host, timeout, Check.HTTPS, probe_https, rating.rate_https))
    results.append(_measure(host, timeout, Check.CAA, probe_caa, rating.rate_caa))
    results.append(_measure(host, timeout, Check.PQ_KEX, probe_pq_kex, rating.rate_pq_kex))

    ordered = tuple(sorted(results, key=lambda r: list(Check).index(r.check)))
    report = DomainReport(target, ordered, rating.overall(ordered), datetime.now(UTC))
    log.info("scanned", extra={"host": host, "overall": report.overall.value})
    return report


def scan_all(
    targets: Iterable[Target],
    config: Config,
    sleep: Callable[[float], None] = time.sleep,
) -> list[DomainReport]:
    reports = []
    for index, target in enumerate(targets):
        if index:
            sleep(config.delay_seconds)
        reports.append(scan_target(target, config))
    return reports


def _measure[T](
    host: str,
    timeout: float,
    check: Check,
    probe: Callable[[str, float], T],
    rate: Callable[[T], CheckResult],
) -> CheckResult:
    try:
        observation = probe(host, timeout)
    except ProbeError as exc:
        _log_failure(host, check.value, exc)
        return rating.unmeasured(check, exc)
    return rate(observation)


def _log_failure(host: str, probe: str, exc: ProbeError) -> None:
    log.warning("probe failed", extra={"host": host, "probe": probe, "error": str(exc)})

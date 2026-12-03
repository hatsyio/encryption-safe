import dns.exception
import dns.resolver

from encryption_safe.errors import ProbeError
from encryption_safe.observations import CaaObservation


def caa_lookup_names(host: str) -> list[str]:
    """Names to query, most specific first (RFC 8659 tree climbing), stopping above the TLD."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def probe_caa(host: str, timeout: float) -> CaaObservation:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    for name in caa_lookup_names(host):
        try:
            answer = resolver.resolve(name, "CAA")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException as exc:
            raise ProbeError(f"CAA lookup for {name} failed: {exc}") from exc
        return CaaObservation(records=tuple(sorted(r.to_text() for r in answer)), found_at=name)
    return CaaObservation(records=(), found_at=None)

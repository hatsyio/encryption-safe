"""Traffic-light rules. Pure functions: observation in, colored check result out.

The overall color counts the checks a site operator can act on today, including post-quantum
key exchange. Post-quantum authentication is reported but excluded: public CAs do not issue
ML-DSA certificates yet (see README, "How to read the colors" and "Decisions").
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from encryption_safe.errors import ProbeError
from encryption_safe.observations import (
    CaaObservation,
    CertInfo,
    ChainObservation,
    HttpsObservation,
    PqKexObservation,
    Protocol,
    ProtocolObservation,
)

ONE_YEAR_SECONDS = 31_536_000
_WEAK_HASHES = {"md5", "sha1"}


class Color(StrEnum):
    GREEN = "green"
    YELLOW = "yellow"
    RED = "red"
    GREY = "grey"  # could not measure


class Check(StrEnum):
    CERTIFICATE = "certificate"
    KEY = "key"
    PROTOCOLS = "protocols"
    HTTPS = "https_hsts"
    CAA = "caa"
    PQ_AUTH = "pq_auth"
    PQ_KEX = "pq_kex"


CHECK_LABELS = {
    Check.CERTIFICATE: "Certificate chain",
    Check.KEY: "Certificate key",
    Check.PROTOCOLS: "TLS versions",
    Check.HTTPS: "HTTPS + HSTS",
    Check.CAA: "CAA record",
    Check.PQ_AUTH: "PQ authentication",
    Check.PQ_KEX: "PQ key exchange",
}

INFORMATIONAL_CHECKS = frozenset({Check.PQ_AUTH})
_SEVERITY = {Color.RED: 0, Color.GREY: 1, Color.YELLOW: 2, Color.GREEN: 3}


@dataclass(frozen=True)
class CheckResult:
    check: Check
    color: Color
    summary: str  # short label for the table cell
    detail: str  # one-sentence explanation

    @property
    def counts_toward_overall(self) -> bool:
        return self.check not in INFORMATIONAL_CHECKS


def unmeasured(check: Check, failure: ProbeError) -> CheckResult:
    return CheckResult(check, Color.GREY, "not measured", str(failure))


def rate_certificate(obs: ChainObservation) -> CheckResult:
    if obs.missing_intermediate:
        return CheckResult(
            Check.CERTIFICATE,
            Color.YELLOW,
            "incomplete chain",
            "The server omits its intermediate certificate. Desktop browsers usually fetch it; "
            "apps and strict clients reject the connection.",
        )
    if not obs.verified:
        return CheckResult(
            Check.CERTIFICATE,
            Color.RED,
            "invalid",
            f"Standard TLS validation rejects this certificate: {obs.verify_error}.",
        )
    issuer = obs.leaf.issuer
    return CheckResult(
        Check.CERTIFICATE,
        Color.GREEN,
        "valid",
        f"Chain validates against public roots; hostname matches. Issuer: {issuer}.",
    )


def rate_key(obs: ChainObservation) -> CheckResult:
    """Rate the weakest key in the whole chain (leaf, intermediates, root) on the CNSA baseline.

    A forger needs to break only one key in the chain, so the weakest one sets the color.
    """
    leaf_label = _key_label(obs.leaf)
    for index, cert in enumerate(obs.chain):
        if cert.subject != cert.issuer and cert.signature_hash in _WEAK_HASHES:
            role = _chain_role(index, cert)
            return CheckResult(
                Check.KEY,
                Color.RED,
                f"{leaf_label}, {(cert.signature_hash or '').upper()} ({role})",
                f"The {role} certificate is signed with a broken hash; a forged certificate is "
                "feasible.",
            )

    grades = [(_grade_key(cert), index, cert) for index, cert in enumerate(obs.chain)]
    (color, reason), index, weakest = min(grades, key=lambda g: (_SEVERITY[g[0][0]], g[1]))
    role = _chain_role(index, weakest)
    summary = leaf_label if index == 0 else f"{leaf_label} · {role} {_key_label(weakest)}"
    return CheckResult(
        Check.KEY,
        color,
        summary,
        f"Weakest key in the chain: {_key_label(weakest)} ({role}). {reason}",
    )


def _grade_key(cert: CertInfo) -> tuple[Color, str]:
    if cert.post_quantum:
        return Color.GREEN, "Post-quantum signature key."
    bits = cert.key_bits or 0
    match cert.key_type:
        case "RSA" if bits < 2048:
            return Color.RED, "RSA below 2048 bits is breakable today."
        case "RSA" if bits < 3072:
            return Color.YELLOW, (
                "RSA-2048 is legacy only: the CNSA baseline is RSA 3072 or P-384 "
                "(NSA advisory, 2026-12-02)."
            )
        case "RSA":
            return Color.GREEN, "RSA of 3072 bits or more meets the CNSA baseline."
        case "EC" if bits < 256:
            return Color.RED, "Elliptic curve below 256 bits."
        case "EC" if bits < 384:
            return Color.YELLOW, (
                "P-256 is below the CNSA baseline of P-384; the NSA advisory of 2026-12-02 "
                "flags curves other than P-384 and P-521."
            )
        case "EC":
            return Color.GREEN, "P-384 or P-521 meets the CNSA baseline."
        case "Ed25519" | "Ed448":
            return Color.YELLOW, (
                "EdDSA is not approved in CNSA; the NSA advisory of 2026-12-02 flags it."
            )
        case _:
            return Color.YELLOW, "Unrecognised key algorithm; review by hand."


def _key_label(cert: CertInfo) -> str:
    return f"{cert.key_type}-{cert.key_bits}" if cert.key_bits else cert.key_type


def _chain_role(index: int, cert: CertInfo) -> str:
    if index == 0:
        return "leaf"
    return "root" if cert.subject == cert.issuer else "intermediate"


def rate_protocols(obs: ProtocolObservation) -> CheckResult:
    versions = ", ".join(sorted(p.value for p in obs.accepted))
    legacy = obs.accepted & {Protocol.TLS1_0, Protocol.TLS1_1}
    if legacy:
        return CheckResult(
            Check.PROTOCOLS,
            Color.RED,
            versions,
            "Accepts TLS 1.0/1.1, which allow downgrade attacks and weak authentication.",
        )
    if Protocol.TLS1_3 not in obs.accepted:
        return CheckResult(
            Check.PROTOCOLS,
            Color.YELLOW,
            versions,
            "No TLS 1.3: no post-quantum key exchange possible and weaker downgrade protection.",
        )
    return CheckResult(Check.PROTOCOLS, Color.GREEN, versions, "Modern protocols only.")


def rate_https(obs: HttpsObservation) -> CheckResult:
    if obs.plaintext_served:
        return CheckResult(
            Check.HTTPS,
            Color.RED,
            "serves http://",
            "Answers over plain HTTP without redirecting; an attacker can impersonate the site "
            "on the first request.",
        )
    if obs.https_blocked:
        return CheckResult(
            Check.HTTPS,
            Color.GREY,
            f"blocked (HTTP {obs.https_status})",
            f"The site answered HTTP {obs.https_status} to the probe (typical of bot protection), "
            "so its HSTS policy could not be read.",
        )
    if obs.hsts is None:
        return CheckResult(
            Check.HTTPS,
            Color.YELLOW,
            "no HSTS",
            "No valid Strict-Transport-Security header; an attacker can strip HTTPS on a first "
            "visit typed as http://.",
        )
    flags = [
        f
        for f, on in (("subdomains", obs.hsts.include_subdomains), ("preload", obs.hsts.preload))
        if on
    ]
    summary = f"HSTS {obs.hsts.max_age // 86_400}d" + (f" ({', '.join(flags)})" if flags else "")
    if obs.hsts.max_age < ONE_YEAR_SECONDS:
        return CheckResult(
            Check.HTTPS,
            Color.YELLOW,
            summary,
            "HSTS max-age is below one year; browsers forget the policy too soon.",
        )
    return CheckResult(
        Check.HTTPS,
        Color.GREEN,
        summary,
        "Browsers refuse plain HTTP to this host for at least one year.",
    )


def rate_caa(obs: CaaObservation) -> CheckResult:
    if not obs.records:
        return CheckResult(
            Check.CAA,
            Color.YELLOW,
            "none",
            "No CAA record: any public CA may issue a certificate for this name.",
        )
    issuers = sorted({_caa_value(r) for r in obs.records if " issue " in f" {r} "})
    summary = ", ".join(issuers) if issuers else "present"
    return CheckResult(
        Check.CAA,
        Color.GREEN,
        summary,
        f"CAA at {obs.found_at} restricts which CAs can issue certificates.",
    )


def rate_pq_auth(obs: ChainObservation) -> CheckResult:
    pq = sum(1 for cert in obs.chain if cert.post_quantum)
    if pq == len(obs.chain):
        return CheckResult(
            Check.PQ_AUTH, Color.GREEN, "full chain", "Every certificate in the chain is PQ."
        )
    if pq:
        return CheckResult(
            Check.PQ_AUTH,
            Color.YELLOW,
            f"{pq}/{len(obs.chain)} certs",
            "Part of the chain is post-quantum; classical links can still be forged.",
        )
    return CheckResult(
        Check.PQ_AUTH,
        Color.YELLOW,
        "not available",
        "Classical chain. Public CAs do not issue ML-DSA certificates yet, "
        "so no site can fix this.",
    )


def rate_pq_kex(obs: PqKexObservation) -> CheckResult:
    if obs.group is None:
        return CheckResult(
            Check.PQ_KEX,
            Color.YELLOW,
            "classical only",
            "Only classical key exchange: recorded traffic could be decrypted later. The NSA "
            "advisory of 2026-12-02 endorses hybrid ML-KEM (RFC 10024) for TLS.",
        )
    return CheckResult(
        Check.PQ_KEX,
        Color.GREEN,
        obs.group,
        "Hybrid ML-KEM key exchange protects sessions against later quantum decryption.",
    )


def overall(results: Iterable[CheckResult]) -> Color:
    colors = {r.color for r in results if r.counts_toward_overall}
    for color in (Color.RED, Color.GREY, Color.YELLOW):
        if color in colors:
            return color
    return Color.GREEN


def _caa_value(record: str) -> str:
    # Presentation format: <flags> <tag> "<value>"; keep the CA domain only.
    value = record.split(maxsplit=2)[-1].strip('"')
    return value.split(";", 1)[0].strip() or "none (issuance forbidden)"

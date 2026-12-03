"""Typed results of the network probes. Rating rules consume these; they never touch the network."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

# Statuses that bot protection typically returns. Other errors (404, 500) are real answers.
BOT_WALL_STATUSES = frozenset({401, 403, 429, 503})


class Protocol(StrEnum):
    TLS1_0 = "TLSv1.0"
    TLS1_1 = "TLSv1.1"
    TLS1_2 = "TLSv1.2"
    TLS1_3 = "TLSv1.3"


@dataclass(frozen=True)
class CertInfo:
    subject: str
    issuer: str
    key_type: str  # RSA, EC, Ed25519, Ed448, ML-DSA-*, SLH-DSA, other
    key_bits: int | None
    signature_hash: str | None  # None for algorithms without a separate hash (EdDSA, ML-DSA)
    signature_algorithm_oid: str
    not_after: datetime
    post_quantum: bool


@dataclass(frozen=True)
class ChainObservation:
    verified: bool
    verify_error: str | None
    chain: tuple[CertInfo, ...]  # leaf first; includes the trust anchor when verified

    @property
    def leaf(self) -> CertInfo:
        return self.chain[0]

    @property
    def missing_intermediate(self) -> bool:
        """The server sent only its leaf, and the leaf's issuer is not a trusted root."""
        return (
            not self.verified
            and len(self.chain) == 1
            and self.verify_error == "unable to get local issuer certificate"
        )


@dataclass(frozen=True)
class ProtocolObservation:
    accepted: frozenset[Protocol]


@dataclass(frozen=True)
class PqKexObservation:
    group: str | None  # negotiated hybrid ML-KEM group, None if the server refused all of them


@dataclass(frozen=True)
class HstsPolicy:
    max_age: int
    include_subdomains: bool
    preload: bool


@dataclass(frozen=True)
class HttpsObservation:
    https_status: int | None  # None if the certificate was rejected before any HTTP exchange
    hsts: HstsPolicy | None
    hsts_raw: str | None
    port_80_open: bool
    http_final_status: int | None  # last status on the http:// chain; None if it reached https://

    @property
    def plaintext_served(self) -> bool:
        """http:// answered with content (2xx) instead of redirecting to https://."""
        return self.http_final_status is not None and 200 <= self.http_final_status < 300

    @property
    def https_blocked(self) -> bool:
        """The HTTPS answer is an error page (often bot protection), so a missing header proves
        nothing about what browsers receive."""
        return self.https_status in BOT_WALL_STATUSES and self.hsts_raw is None


@dataclass(frozen=True)
class CaaObservation:
    records: tuple[str, ...]
    found_at: str | None  # the DNS name that holds the records (CAA climbs to parent names)

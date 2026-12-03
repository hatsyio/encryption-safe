from dataclasses import replace
from datetime import UTC, datetime

import pytest

from encryption_safe import rating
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
from encryption_safe.probes.https import parse_hsts
from encryption_safe.rating import Check, CheckResult, Color

LEAF = CertInfo(
    subject="CN=www.example.es",
    issuer="CN=Example CA",
    key_type="EC",
    key_bits=384,
    signature_hash="sha256",
    signature_algorithm_oid="1.2.840.10045.4.3.2",
    not_after=datetime(2027, 1, 1, tzinfo=UTC),
    post_quantum=False,
)
INTERMEDIATE = replace(
    LEAF, subject="CN=Example CA", issuer="CN=Example Root", key_type="RSA", key_bits=3072
)
ROOT = replace(
    LEAF, subject="CN=Example Root", issuer="CN=Example Root", key_type="RSA", key_bits=4096
)


def chain(*certs: CertInfo, verified: bool = True) -> ChainObservation:
    return ChainObservation(verified, None if verified else "certificate has expired", certs)


def https(
    *, hsts: str | None, https_status: int | None = 200, http_final: int | None = None
) -> HttpsObservation:
    return HttpsObservation(
        https_status=https_status,
        hsts=parse_hsts(hsts) if hsts else None,
        hsts_raw=hsts,
        port_80_open=True,
        http_final_status=http_final,
    )


def test_certificate_valid_and_invalid() -> None:
    assert rating.rate_certificate(chain(LEAF, ROOT)).color is Color.GREEN
    invalid = rating.rate_certificate(chain(LEAF, verified=False))
    assert invalid.color is Color.RED
    assert "expired" in invalid.detail


def test_leaf_only_chain_with_unknown_issuer_is_incomplete_not_invalid() -> None:
    leaf_only = ChainObservation(False, "unable to get local issuer certificate", (LEAF,))
    result = rating.rate_certificate(leaf_only)
    assert (result.color, result.summary) == (Color.YELLOW, "incomplete chain")
    # The same error with a full chain means an untrusted CA: still red.
    untrusted = ChainObservation(False, "unable to get local issuer certificate", (LEAF, ROOT))
    assert rating.rate_certificate(untrusted).color is Color.RED


@pytest.mark.parametrize(
    ("key_type", "bits", "sig_hash", "color"),
    [
        ("RSA", 1024, "sha256", Color.RED),
        ("RSA", 2048, "sha256", Color.YELLOW),
        ("RSA", 3072, "sha256", Color.GREEN),
        ("RSA", 4096, "sha1", Color.RED),
        # CNSA baseline (NSA advisory 2026-12-02): P-256 and EdDSA are below it.
        ("EC", 224, "sha256", Color.RED),
        ("EC", 256, "sha256", Color.YELLOW),
        ("EC", 384, "sha384", Color.GREEN),
        ("EC", 521, "sha512", Color.GREEN),
        ("Ed25519", 256, None, Color.YELLOW),
        ("Ed448", 456, None, Color.YELLOW),
        ("ML-DSA-65", None, None, Color.GREEN),
        ("other", None, "sha256", Color.YELLOW),
    ],
)
def test_key_strength(key_type: str, bits: int | None, sig_hash: str | None, color: Color) -> None:
    leaf = replace(
        LEAF,
        key_type=key_type,
        key_bits=bits,
        signature_hash=sig_hash,
        post_quantum=key_type.startswith("ML-DSA"),
    )
    assert rating.rate_key(chain(leaf)).color is color


def test_strong_chain_is_green_and_shows_leaf_only() -> None:
    result = rating.rate_key(chain(LEAF, INTERMEDIATE, ROOT))
    assert (result.color, result.summary) == (Color.GREEN, "EC-384")


def test_weakest_certificate_in_chain_sets_the_color() -> None:
    weak_root = replace(ROOT, key_bits=2048)
    result = rating.rate_key(chain(LEAF, INTERMEDIATE, weak_root))
    assert result.color is Color.YELLOW
    assert result.summary == "EC-384 · root RSA-2048"
    assert "(root)" in result.detail
    weak_intermediate = replace(INTERMEDIATE, key_type="EC", key_bits=256)
    summary = rating.rate_key(chain(LEAF, weak_intermediate, ROOT)).summary
    assert summary == "EC-384 · intermediate EC-256"


def test_weak_hash_on_intermediate_is_red_but_ignored_on_self_signed_root() -> None:
    sha1_intermediate = replace(INTERMEDIATE, signature_hash="sha1")
    assert rating.rate_key(chain(LEAF, sha1_intermediate, ROOT)).color is Color.RED
    # Clients never verify a root's self-signature, so SHA-1 there is harmless.
    sha1_root = replace(ROOT, signature_hash="sha1")
    assert rating.rate_key(chain(LEAF, INTERMEDIATE, sha1_root)).color is Color.GREEN


@pytest.mark.parametrize(
    ("accepted", "color"),
    [
        ({Protocol.TLS1_2, Protocol.TLS1_3}, Color.GREEN),
        ({Protocol.TLS1_3}, Color.GREEN),
        ({Protocol.TLS1_2}, Color.YELLOW),
        ({Protocol.TLS1_1, Protocol.TLS1_2, Protocol.TLS1_3}, Color.RED),
        ({Protocol.TLS1_0, Protocol.TLS1_2}, Color.RED),
    ],
)
def test_protocols(accepted: set[Protocol], color: Color) -> None:
    assert rating.rate_protocols(ProtocolObservation(frozenset(accepted))).color is color


@pytest.mark.parametrize(
    ("obs", "color", "summary"),
    [
        (
            https(hsts="max-age=63072000; includeSubDomains; preload"),
            Color.GREEN,
            "HSTS 730d (subdomains, preload)",
        ),
        (https(hsts="max-age=31536000"), Color.GREEN, "HSTS 365d"),
        (https(hsts="max-age=86400"), Color.YELLOW, "HSTS 1d"),
        (https(hsts=None), Color.YELLOW, "no HSTS"),
        (https(hsts=None, https_status=403), Color.GREY, "blocked (HTTP 403)"),
        (https(hsts=None, https_status=429), Color.GREY, "blocked (HTTP 429)"),
        # A 404 is a real answer from the server: the missing header counts.
        (https(hsts=None, https_status=404), Color.YELLOW, "no HSTS"),
        (https(hsts="max-age=63072000", http_final=200), Color.RED, "serves http://"),
        # A 403 page over http:// is not site content: rate on HSTS alone.
        (https(hsts="max-age=63072000", http_final=403), Color.GREEN, "HSTS 730d"),
        # Invalid certificate: no HTTP exchange; the certificate check carries the red.
        (https(hsts=None, https_status=None), Color.YELLOW, "no HSTS"),
    ],
)
def test_https_hsts(obs: HttpsObservation, color: Color, summary: str) -> None:
    result = rating.rate_https(obs)
    assert (result.color, result.summary) == (color, summary)


def test_caa() -> None:
    present = CaaObservation(('0 issue "digicert.com"', '0 iodef "mailto:x@y.es"'), "example.es")
    result = rating.rate_caa(present)
    assert (result.color, result.summary) == (Color.GREEN, "digicert.com")
    assert rating.rate_caa(CaaObservation((), None)).color is Color.YELLOW


def test_pq_columns() -> None:
    pq_leaf = replace(LEAF, key_type="ML-DSA-65", key_bits=None, post_quantum=True)
    assert rating.rate_pq_auth(chain(LEAF, ROOT)).summary == "not available"
    assert rating.rate_pq_auth(chain(pq_leaf, ROOT)).summary == "1/2 certs"
    assert rating.rate_pq_auth(chain(pq_leaf)).color is Color.GREEN
    assert rating.rate_pq_kex(PqKexObservation("X25519MLKEM768")).color is Color.GREEN
    assert rating.rate_pq_kex(PqKexObservation(None)).color is Color.YELLOW


def result(check: Check, color: Color) -> CheckResult:
    return CheckResult(check, color, "", "")


@pytest.mark.parametrize(
    ("colors", "expected"),
    [
        ({Check.CERTIFICATE: Color.GREEN, Check.KEY: Color.GREEN}, Color.GREEN),
        ({Check.CERTIFICATE: Color.GREEN, Check.KEY: Color.YELLOW}, Color.YELLOW),
        ({Check.CERTIFICATE: Color.GREY, Check.KEY: Color.YELLOW}, Color.GREY),
        ({Check.CERTIFICATE: Color.GREY, Check.KEY: Color.RED}, Color.RED),
        # PQ authentication never changes the overall color (no public CA issues ML-DSA yet).
        ({Check.CERTIFICATE: Color.GREEN, Check.PQ_AUTH: Color.YELLOW}, Color.GREEN),
        # PQ key exchange counts since the NSA advisory of 2026-12-02.
        ({Check.CERTIFICATE: Color.GREEN, Check.PQ_KEX: Color.YELLOW}, Color.YELLOW),
    ],
)
def test_overall(colors: dict[Check, Color], expected: Color) -> None:
    assert rating.overall(result(c, col) for c, col in colors.items()) is expected


def test_unmeasured_is_grey_with_reason() -> None:
    failure = rating.unmeasured(Check.CAA, ProbeError("CAA lookup timed out"))
    assert (failure.color, failure.detail) == (Color.GREY, "CAA lookup timed out")

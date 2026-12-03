from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from encryption_safe.observations import CertInfo

# FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) public key algorithm OIDs, NIST CSOR arc.
ML_DSA_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
SLH_DSA_OIDS = {f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)}


def describe_certificate(der: bytes) -> CertInfo:
    cert = x509.load_der_x509_certificate(der)
    key_type, key_bits = _key_type(cert)
    try:
        hash_algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        hash_algorithm = None
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        key_type=key_type,
        key_bits=key_bits,
        signature_hash=hash_algorithm.name if hash_algorithm is not None else None,
        signature_algorithm_oid=cert.signature_algorithm_oid.dotted_string,
        not_after=cert.not_valid_after_utc,
        post_quantum=key_type.startswith(("ML-DSA", "SLH-DSA")),
    )


def _key_type(cert: x509.Certificate) -> tuple[str, int | None]:
    # Check PQ OIDs first: the installed cryptography build may not load these keys.
    oid = cert.public_key_algorithm_oid.dotted_string
    if oid in ML_DSA_OIDS:
        return ML_DSA_OIDS[oid], None
    if oid in SLH_DSA_OIDS:
        return SLH_DSA_OIDS[oid], None

    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return "other", None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    return "other", None

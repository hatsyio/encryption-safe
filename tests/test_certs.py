import pytest

from encryption_safe.certs import describe_certificate
from tests.conftest import issue, make_key


@pytest.mark.parametrize(
    ("kind", "size", "key_type", "bits"),
    [("rsa", 2048, "RSA", 2048), ("rsa", 3072, "RSA", 3072), ("ec", 256, "EC", 256)],
)
def test_describes_classical_keys(kind: str, size: int, key_type: str, bits: int) -> None:
    info = describe_certificate(issue("example.test", make_key(kind, size)).der)
    assert (info.key_type, info.key_bits) == (key_type, bits)
    assert info.signature_hash == "sha256"
    assert info.post_quantum is False
    assert info.subject == "CN=example.test"

import pytest

from encryption_safe.observations import HstsPolicy
from encryption_safe.probes.https import parse_hsts


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("max-age=31536000", HstsPolicy(31_536_000, False, False)),
        ("max-age=63072000; includeSubDomains; preload", HstsPolicy(63_072_000, True, True)),
        ('MAX-AGE="600" ; INCLUDESUBDOMAINS', HstsPolicy(600, True, False)),
        ("includeSubDomains", None),
        ("max-age=abc", None),
    ],
)
def test_parse_hsts(header: str, expected: HstsPolicy | None) -> None:
    assert parse_hsts(header) == expected

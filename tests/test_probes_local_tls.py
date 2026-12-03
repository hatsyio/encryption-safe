"""Run the real probes against a local `openssl s_server`. No internet access needed."""

from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from encryption_safe.errors import ProbeError
from encryption_safe.observations import Protocol
from encryption_safe.probes.chain import probe_chain
from encryption_safe.probes.handshake import classify_output, probe_pq_kex, probe_protocols
from tests.conftest import Issued, issue, make_key

type StartServer = Callable[[Issued, list[str]], int]
HOST = "localhost"
TIMEOUT = 5.0


@pytest.fixture
def ca_and_leaf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Issued, Issued]:
    """A private CA trusted through SSL_CERT_FILE, and an EC leaf for localhost."""
    ca = issue("Test Root CA", make_key("rsa", 3072), is_ca=True)
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(ca.cert.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    return ca, issue(HOST, make_key("ec"), ca)


def test_modern_server_protocols_and_pq_kex(tls_server: StartServer) -> None:
    port = tls_server(issue(HOST, make_key("ec")), [])
    assert probe_protocols(HOST, TIMEOUT, port).accepted == {Protocol.TLS1_2, Protocol.TLS1_3}
    assert probe_pq_kex(HOST, TIMEOUT, port).group == "X25519MLKEM768"


def test_classical_groups_only_server(tls_server: StartServer) -> None:
    port = tls_server(issue(HOST, make_key("ec")), ["-groups", "X25519:P-256"])
    assert probe_pq_kex(HOST, TIMEOUT, port).group is None


def test_tls12_only_server(tls_server: StartServer) -> None:
    port = tls_server(issue(HOST, make_key("rsa")), ["-no_tls1_3"])
    assert probe_protocols(HOST, TIMEOUT, port).accepted == {Protocol.TLS1_2}
    assert probe_pq_kex(HOST, TIMEOUT, port).group is None


def test_legacy_tls10_is_detected(tls_server: StartServer) -> None:
    port = tls_server(issue(HOST, make_key("rsa")), ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"])
    assert probe_protocols(HOST, TIMEOUT, port).accepted == {Protocol.TLS1_0}


def test_closed_port_raises_probe_error() -> None:
    with pytest.raises(ProbeError):
        probe_protocols(HOST, TIMEOUT, port=1)


def test_unrecognised_output_fails_loudly() -> None:
    with pytest.raises(ProbeError, match="unrecognised"):
        classify_output(HOST, 443, "something unexpected")


def test_trusted_chain_is_verified(
    tls_server: StartServer, ca_and_leaf: tuple[Issued, Issued], tmp_path: Path
) -> None:
    ca, leaf = ca_and_leaf
    ca_path, _ = ca.write(tmp_path, "chain-ca")
    port = tls_server(leaf, ["-cert_chain", str(ca_path)])
    obs = probe_chain(HOST, TIMEOUT, port)
    assert obs.verified
    assert [c.key_type for c in obs.chain] == ["EC", "RSA"]
    assert obs.leaf.subject == f"CN={HOST}"


def test_untrusted_chain_is_reported_not_raised(tls_server: StartServer) -> None:
    port = tls_server(issue(HOST, make_key("rsa")), [])
    obs = probe_chain(HOST, TIMEOUT, port)
    assert not obs.verified
    assert obs.verify_error is not None
    assert "self-signed" in obs.verify_error
    assert obs.leaf.key_type == "RSA"

"""Handshake probes through the OpenSSL CLI.

Python's ssl module cannot pick key exchange groups or force legacy protocol versions, so these
probes run `openssl s_client` (OpenSSL >= 3.5, checked at startup) and parse its summary line.
"""

import re
import subprocess
from dataclasses import dataclass

from encryption_safe.errors import ProbeError
from encryption_safe.observations import PqKexObservation, Protocol, ProtocolObservation

# Hybrid ML-KEM groups standardised for TLS 1.3 (draft-ietf-tls-ecdhe-mlkem).
PQ_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")

_PROTOCOL_FLAGS = {
    Protocol.TLS1_0: "-tls1",
    Protocol.TLS1_1: "-tls1_1",
    Protocol.TLS1_2: "-tls1_2",
    Protocol.TLS1_3: "-tls1_3",
}

# SECLEVEL=0 lets the client offer legacy protocols and SHA-1 signatures, so that the probe
# detects what the server accepts instead of what modern OpenSSL refuses to send.
_LEGACY_CIPHERS = "DEFAULT:@SECLEVEL=0"

_SUMMARY_RE = re.compile(r"^New, (?P<version>\S+), Cipher is (?P<cipher>\S+)", re.MULTILINE)
_GROUP_RE = re.compile(r"^Negotiated TLS1\.3 group: (?P<group>\S+)", re.MULTILINE)
_CONNECT_FAILURE_RE = re.compile(
    r"connect:errno|BIO_connect|BIO_lookup|getaddrinfo|Connection refused|timed out",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HandshakeResult:
    accepted: bool
    output: str


def probe_protocols(host: str, timeout: float, port: int = 443) -> ProtocolObservation:
    accepted = frozenset(
        protocol
        for protocol, flag in _PROTOCOL_FLAGS.items()
        if handshake(host, port, timeout, [flag, "-cipher", _LEGACY_CIPHERS]).accepted
    )
    if not accepted:
        raise ProbeError(f"{host}:{port} completed no TLS handshake with any protocol version")
    return ProtocolObservation(accepted=accepted)


def probe_pq_kex(host: str, timeout: float, port: int = 443) -> PqKexObservation:
    """Offer only hybrid PQ groups: the handshake succeeds only if the server supports one."""
    result = handshake(host, port, timeout, ["-tls1_3", "-groups", ":".join(PQ_GROUPS)])
    if not result.accepted:
        return PqKexObservation(group=None)
    match = _GROUP_RE.search(result.output)
    if match is None:
        raise ProbeError(f"{host}:{port}: handshake succeeded but OpenSSL reported no group")
    return PqKexObservation(group=match["group"])


def handshake(host: str, port: int, timeout: float, extra_args: list[str]) -> HandshakeResult:
    command = [
        "openssl",
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        *extra_args,
    ]
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, host validated by domains.load_targets
            command,
            input="",  # closed stdin makes s_client exit right after the handshake
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ProbeError(f"openssl s_client to {host}:{port} timed out after {timeout}s") from exc
    except OSError as exc:
        raise ProbeError(f"cannot run openssl: {exc}") from exc
    return classify_output(host, port, completed.stdout + completed.stderr)


def classify_output(host: str, port: int, output: str) -> HandshakeResult:
    summary = _SUMMARY_RE.search(output)
    if summary is None:
        if _CONNECT_FAILURE_RE.search(output):
            raise ProbeError(f"cannot connect to {host}:{port}: {_last_line(output)}")
        raise ProbeError(f"unrecognised openssl output for {host}:{port}: {_last_line(output)}")
    return HandshakeResult(accepted=summary["cipher"] != "(NONE)", output=output)


def _last_line(output: str) -> str:
    lines = [line for line in output.strip().splitlines() if line.strip()]
    return lines[-1] if lines else "<no output>"

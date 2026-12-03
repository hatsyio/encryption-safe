import socket
import ssl

from encryption_safe.certs import describe_certificate
from encryption_safe.errors import ProbeError
from encryption_safe.observations import CertInfo, ChainObservation


def probe_chain(host: str, timeout: float, port: int = 443) -> ChainObservation:
    """Validate the certificate chain against the system trust store, the way a browser would.

    If validation fails, connect again without validation, so the report can still show what
    the server presents.
    """
    try:
        ders = _fetch_chain(host, port, timeout, ssl.create_default_context())
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
        ders = _fetch_chain(host, port, timeout, _unverified_context())
        return ChainObservation(verified=False, verify_error=verify_error, chain=_describe(ders))
    return ChainObservation(verified=True, verify_error=None, chain=_describe(ders))


def _fetch_chain(host: str, port: int, timeout: float, context: ssl.SSLContext) -> list[bytes]:
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            context.wrap_socket(sock, server_hostname=host) as tls,
        ):
            chain = tls.get_verified_chain()
    except ssl.SSLCertVerificationError:
        raise
    except (OSError, ssl.SSLError) as exc:
        raise ProbeError(f"TLS connection to {host}:{port} failed: {exc}") from exc
    if not chain:
        raise ProbeError(f"{host}:{port} presented no certificate")
    return chain


def _unverified_context() -> ssl.SSLContext:
    # Used only to read and report an already-rejected chain; nothing is sent over it.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _describe(ders: list[bytes]) -> tuple[CertInfo, ...]:
    return tuple(describe_certificate(der) for der in ders)

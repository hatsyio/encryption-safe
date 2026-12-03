import http.client
import re
import ssl
from urllib.parse import urljoin, urlsplit

from encryption_safe.errors import ProbeError
from encryption_safe.observations import HstsPolicy, HttpsObservation

USER_AGENT = (
    "encryption-safe/0.1 (TLS authentication audit; +https://github.com/hatsyio/encryption-safe)"
)
MAX_REDIRECTS = 5
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_MAX_AGE_RE = re.compile(r'^max-age\s*=\s*"?(\d+)"?$', re.IGNORECASE)


def probe_https(host: str, timeout: float) -> HttpsObservation:
    https_status, hsts_raw = _fetch_hsts_header(host, timeout)
    port_80_open, http_final_status = _check_plain_http(host, timeout)
    return HttpsObservation(
        https_status=https_status,
        hsts=parse_hsts(hsts_raw) if hsts_raw is not None else None,
        hsts_raw=hsts_raw,
        port_80_open=port_80_open,
        http_final_status=http_final_status,
    )


def parse_hsts(header: str) -> HstsPolicy | None:
    """Parse a Strict-Transport-Security header (RFC 6797). Return None if max-age is missing."""
    max_age: int | None = None
    include_subdomains = False
    preload = False
    for directive in (part.strip() for part in header.split(";")):
        lowered = directive.lower()
        if match := _MAX_AGE_RE.match(directive):
            max_age = int(match[1])
        elif lowered == "includesubdomains":
            include_subdomains = True
        elif lowered == "preload":
            preload = True
    if max_age is None:
        return None
    return HstsPolicy(max_age=max_age, include_subdomains=include_subdomains, preload=preload)


def _fetch_hsts_header(host: str, timeout: float) -> tuple[int | None, str | None]:
    # Browsers ignore HSTS sent over a connection with an invalid certificate, so verify here too.
    connection = http.client.HTTPSConnection(
        host, 443, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        connection.request("GET", "/", headers={"User-Agent": USER_AGENT})
        response = connection.getresponse()
        return response.status, response.getheader("Strict-Transport-Security")
    except ssl.SSLCertVerificationError:
        return None, None
    except (OSError, http.client.HTTPException) as exc:
        raise ProbeError(f"HTTPS request to {host} failed: {exc}") from exc
    finally:
        connection.close()


def _check_plain_http(host: str, timeout: float) -> tuple[bool, int | None]:
    """Return (port_80_open, final status of the http:// chain, or None if it reached https://).

    Follow redirects while they stay on http://.
    """
    url = f"http://{host}/"
    for hop in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        if parts.scheme == "https":
            return True, None
        connection = http.client.HTTPConnection(
            parts.hostname or host, parts.port or 80, timeout=timeout
        )
        try:
            connection.request(
                "GET", parts.path or "/", headers={"User-Agent": USER_AGENT, "Host": parts.netloc}
            )
            response = connection.getresponse()
            status, location = response.status, response.getheader("Location")
        except (ConnectionRefusedError, TimeoutError) as exc:
            if hop == 0:
                return False, None  # no plaintext listener at all
            raise ProbeError(f"HTTP redirect chain from {host} broke at {url}: {exc}") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise ProbeError(f"HTTP request to {url} failed: {exc}") from exc
        finally:
            connection.close()
        if status not in _REDIRECT_STATUSES or not location:
            return True, status
        url = urljoin(url, location)
    raise ProbeError(f"more than {MAX_REDIRECTS} plain-HTTP redirects from {host}")

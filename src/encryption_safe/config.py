import os
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass

from encryption_safe.errors import ConfigError

TIMEOUT_VAR = "ENCRYPTION_SAFE_TIMEOUT_SECONDS"
DELAY_VAR = "ENCRYPTION_SAFE_DELAY_SECONDS"

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_DELAY_SECONDS = 1.0

# ML-KEM key exchange groups (X25519MLKEM768 etc.) first shipped in OpenSSL 3.5.
MIN_OPENSSL_VERSION = (3, 5)


@dataclass(frozen=True)
class Config:
    timeout_seconds: float
    delay_seconds: float


def load_config(env: Mapping[str, str] | None = None) -> Config:
    source = os.environ if env is None else env
    return Config(
        timeout_seconds=_positive_float(
            source, TIMEOUT_VAR, DEFAULT_TIMEOUT_SECONDS, allow_zero=False
        ),
        delay_seconds=_positive_float(source, DELAY_VAR, DEFAULT_DELAY_SECONDS, allow_zero=True),
    )


def _positive_float(
    env: Mapping[str, str], name: str, default: float, *, allow_zero: bool
) -> float:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"env var {name} must be a number, got {raw!r}") from exc
    if value < 0 or (value == 0 and not allow_zero):
        bound = ">= 0" if allow_zero else "> 0"
        raise ConfigError(f"env var {name} must be {bound}, got {raw!r}")
    return value


def require_openssl() -> str:
    """Return the OpenSSL CLI version string, or fail if the CLI is missing or too old."""
    try:
        result = subprocess.run(
            ["openssl", "version"],  # noqa: S607 - resolved from PATH on purpose; the Docker image pins it
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError(f"the openssl CLI is required but could not run: {exc}") from exc
    version = result.stdout.strip()
    match = re.match(r"OpenSSL (\d+)\.(\d+)", version)
    if match is None or (int(match[1]), int(match[2])) < MIN_OPENSSL_VERSION:
        wanted = ".".join(map(str, MIN_OPENSSL_VERSION))
        raise ConfigError(
            f"OpenSSL >= {wanted} is required for post-quantum probes, found {version!r}. "
            "Run the scan with `make scan` (Docker) to use the pinned version."
        )
    return version

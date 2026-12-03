"""Download a pinned gitleaks release, verify its SHA-256, and install the binary.

Used by the `ci` Docker stage: the slim base image has no curl, and the checksum keeps the
download reproducible.
"""

import hashlib
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

ASSETS = {
    # Docker TARGETARCH -> (gitleaks asset arch, expected sha256 of the tarball)
    "amd64": ("x64", "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"),
    "arm64": ("arm64", "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"),
}
VERSION = "8.30.1"


def main(target_arch: str, destination: Path) -> None:
    if target_arch not in ASSETS:
        sys.exit(f"unsupported architecture {target_arch!r}; expected one of {sorted(ASSETS)}")
    asset_arch, expected = ASSETS[target_arch]
    url = (
        f"https://github.com/gitleaks/gitleaks/releases/download/v{VERSION}/"
        f"gitleaks_{VERSION}_linux_{asset_arch}.tar.gz"
    )
    with urllib.request.urlopen(url, timeout=60) as response:
        payload: bytes = response.read()
    actual = hashlib.sha256(payload).hexdigest()
    if actual != expected:
        sys.exit(f"checksum mismatch for {url}: expected {expected}, got {actual}")
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        member = archive.getmember("gitleaks")
        extracted = archive.extractfile(member)
        if extracted is None:
            sys.exit("gitleaks binary missing from the release archive")
        destination.write_bytes(extracted.read())
    destination.chmod(0o755)
    print(f"installed gitleaks {VERSION} ({target_arch}) to {destination}")


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]))

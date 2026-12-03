"""Download a pinned tool release from GitHub, verify its SHA-256, and install the binary.

Used by the `ci` Docker stage: the slim base image has no curl, and the checksums keep the
downloads reproducible. To bump a tool, change its version and both checksums together. Take
the checksums from the project's checksums file, or from the `digest` field that the GitHub API
reports for each release asset (`gh api repos/<repo>/releases/latest`).

Usage: install_release_binary.py <tool> <docker TARGETARCH> <destination directory>
"""

import hashlib
import io
import sys
import tarfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Release:
    repo: str
    version: str
    asset: str  # filename template with {version} and {arch}
    arch_names: dict[str, str]  # Docker TARGETARCH -> the project's arch label
    sha256: dict[str, str]  # Docker TARGETARCH -> expected tarball checksum
    binary: str  # path of the binary inside the tarball, with {version}

    def url(self, target_arch: str) -> str:
        asset = self.asset.format(version=self.version, arch=self.arch_names[target_arch])
        return f"https://github.com/{self.repo}/releases/download/v{self.version}/{asset}"


RELEASES = {
    "gitleaks": Release(
        repo="gitleaks/gitleaks",
        version="8.30.1",
        asset="gitleaks_{version}_linux_{arch}.tar.gz",
        arch_names={"amd64": "x64", "arm64": "arm64"},
        sha256={
            "amd64": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
            "arm64": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
        },
        binary="gitleaks",
    ),
    "actionlint": Release(
        repo="rhysd/actionlint",
        version="1.7.12",
        asset="actionlint_{version}_linux_{arch}.tar.gz",
        arch_names={"amd64": "amd64", "arm64": "arm64"},
        sha256={
            "amd64": "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
            "arm64": "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6",
        },
        binary="actionlint",
    ),
    "shellcheck": Release(
        repo="koalaman/shellcheck",
        version="0.12.0",
        asset="shellcheck-v{version}.linux.{arch}.tar.gz",
        arch_names={"amd64": "x86_64", "arm64": "aarch64"},
        sha256={  # GitHub release asset digests; ShellCheck publishes no checksums file
            "amd64": "11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e",
            "arm64": "67c620344c90f87fe229844d537bc45499c9e6bb93efeb136d0ccf05b6f51aed",
        },
        binary="shellcheck-v{version}/shellcheck",
    ),
}


def install(tool: str, target_arch: str, destination_dir: Path) -> Path:
    if tool not in RELEASES:
        sys.exit(f"unknown tool {tool!r}; expected one of {sorted(RELEASES)}")
    release = RELEASES[tool]
    if target_arch not in release.sha256:
        sys.exit(
            f"unsupported architecture {target_arch!r}; expected one of {sorted(release.sha256)}"
        )
    url = release.url(target_arch)
    # url always comes from the https://github.com/... template in Release.url.
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
        payload: bytes = response.read()
    actual = hashlib.sha256(payload).hexdigest()
    if actual != release.sha256[target_arch]:
        sys.exit(
            f"checksum mismatch for {url}: expected {release.sha256[target_arch]}, got {actual}"
        )
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        extracted = archive.extractfile(
            archive.getmember(release.binary.format(version=release.version))
        )
        if extracted is None:
            sys.exit(f"{tool} binary missing from {url}")
        destination = destination_dir / tool
        destination.write_bytes(extracted.read())
    destination.chmod(0o755)
    print(f"installed {tool} {release.version} ({target_arch}) to {destination}")
    return destination


if __name__ == "__main__":
    install(sys.argv[1], sys.argv[2], Path(sys.argv[3]))

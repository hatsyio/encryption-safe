import csv
import re
from dataclasses import dataclass
from pathlib import Path

from encryption_safe.errors import DomainListError

COLUMNS = ("sector", "organization", "host", "source")

# Strict DNS hostname: lowercase labels, no leading hyphen. The host goes into
# subprocess arguments, so anything that could read as an option is rejected here.
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


@dataclass(frozen=True)
class Target:
    sector: str
    organization: str
    host: str
    source: str


def load_targets(path: Path) -> list[Target]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DomainListError(f"cannot read domain list {path}: {exc}") from exc

    reader = csv.DictReader(text.splitlines())
    if tuple(reader.fieldnames or ()) != COLUMNS:
        raise DomainListError(
            f"{path}: header must be {','.join(COLUMNS)}, got {','.join(reader.fieldnames or ())}"
        )

    targets: list[Target] = []
    seen: set[str] = set()
    for line_no, row in enumerate(reader, start=2):
        target = _parse_row(path, line_no, row)
        if target.host in seen:
            raise DomainListError(f"{path}:{line_no}: duplicate host {target.host!r}")
        seen.add(target.host)
        targets.append(target)

    if not targets:
        raise DomainListError(f"{path}: no domains listed")
    return targets


def _parse_row(path: Path, line_no: int, row: dict[str, str | None]) -> Target:
    values = {column: (row.get(column) or "").strip() for column in COLUMNS}
    for column in ("sector", "organization", "host"):
        if not values[column]:
            raise DomainListError(f"{path}:{line_no}: empty {column}")
    host = values["host"].lower()
    if not _HOST_RE.match(host):
        raise DomainListError(f"{path}:{line_no}: invalid host {values['host']!r}")
    return Target(
        sector=values["sector"],
        organization=values["organization"],
        host=host,
        source=values["source"],
    )

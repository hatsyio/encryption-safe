from pathlib import Path

import pytest

from encryption_safe.domains import Target, load_targets
from encryption_safe.errors import DomainListError

HEADER = "sector,organization,host,source\n"


def write(tmp_path: Path, body: str, header: str = HEADER) -> Path:
    path = tmp_path / "domains.csv"
    path.write_text(header + body, encoding="utf-8")
    return path


def test_loads_and_normalises_hosts(tmp_path: Path) -> None:
    path = write(tmp_path, "Banking, BBVA ,WWW.BBVA.ES,manual\n")
    assert load_targets(path) == [Target("Banking", "BBVA", "www.bbva.es", "manual")]


@pytest.mark.parametrize(
    ("body", "header", "message"),
    [
        ("Banking,BBVA,www.bbva.es,x\n", "sector,org,host,source\n", "header must be"),
        ("Banking,BBVA,-connect,x\n", HEADER, "invalid host"),
        ("Banking,BBVA,www.bbva.es:443,x\n", HEADER, "invalid host"),
        ("Banking,,www.bbva.es,x\n", HEADER, "empty organization"),
        ("Banking,A,a.es,x\nBanking,B,A.ES,x\n", HEADER, "duplicate host"),
        ("", HEADER, "no domains"),
    ],
)
def test_rejects_malformed_lists(tmp_path: Path, body: str, header: str, message: str) -> None:
    with pytest.raises(DomainListError, match=message):
        load_targets(write(tmp_path, body, header))


def test_repository_domain_list_is_valid() -> None:
    targets = load_targets(Path(__file__).parent.parent / "domains.csv")
    assert len(targets) >= 30

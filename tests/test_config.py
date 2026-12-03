import pytest

from encryption_safe.config import (
    DEFAULT_DELAY_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    DELAY_VAR,
    TIMEOUT_VAR,
    load_config,
)
from encryption_safe.errors import ConfigError


def test_defaults_apply_when_unset() -> None:
    config = load_config({})
    assert config.timeout_seconds == DEFAULT_TIMEOUT_SECONDS
    assert config.delay_seconds == DEFAULT_DELAY_SECONDS


def test_values_are_parsed() -> None:
    config = load_config({TIMEOUT_VAR: "3.5", DELAY_VAR: "0"})
    assert config.timeout_seconds == 3.5
    assert config.delay_seconds == 0


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({TIMEOUT_VAR: "ten"}, "must be a number"),
        ({TIMEOUT_VAR: "0"}, "must be > 0"),
        ({DELAY_VAR: "-1"}, "must be >= 0"),
    ],
)
def test_invalid_values_fail_loudly(env: dict[str, str], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_config(env)

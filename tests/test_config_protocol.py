from dataclasses import FrozenInstanceError, is_dataclass
from typing import Any, cast

import pytest

from feistelcipher import (
    FeistelCipher,
    FeistelConfig,
    FeistelConfigError,
)

OPTIONS = {
    "chunk_bits": (4, 4),
    "alphabet": "0123456789",
    "output_length": 4,
    "secret_key": b"private-test-key",
    "rounds": 4,
    "description": "structural config",
    "chunk_warn_ratio": 1.0,
    "chunk_error_ratio": 1.0,
}


def assert_round_trip(config: FeistelConfig) -> None:
    cipher = FeistelCipher([config])
    encoded = cipher.encode(3, 5, encoding_length=4)
    assert len(encoded) == 4
    assert cipher.decode(encoded, num_chunks=2) == (3, 5)


def test_public_config_is_frozen_dataclass() -> None:
    config = FeistelConfig(**cast(Any, OPTIONS))
    assert is_dataclass(FeistelConfig)
    with pytest.raises(FrozenInstanceError):
        cast(Any, config).rounds = 5


@pytest.mark.parametrize("widths", [(4, 4), [4, 4]])
def test_constructor_positional_widths_and_secret_redaction(widths: object) -> None:
    config = FeistelConfig(
        cast(Any, widths), "0123456789", 4, b"private-test-key", 4, "label", 0.9, 1.0
    )
    assert config.chunk_bits == (4, 4)
    assert isinstance(config.chunk_bits, tuple)
    assert config.description == "label"
    assert config.secret_key == b"private-test-key"
    assert "private-test-key" not in repr(config)
    assert "private-test-key" not in str(config)
    assert_round_trip(config)


def test_constructor_copies_mutable_chunk_bits() -> None:
    widths = [4, 4]
    config = FeistelConfig(
        chunk_bits=cast(Any, widths),
        alphabet="0123456789",
        output_length=4,
        secret_key=b"private-test-key",
    )

    widths[0] = 8

    assert config.chunk_bits == (4, 4)


@pytest.mark.parametrize(
    "overrides",
    [
        {"chunk_bits": ()},
        {"chunk_bits": (-1, 3)},
        {"chunk_bits": (3,)},
        {"alphabet": "aa"},
        {"output_length": 3},
        {"rounds": 3},
        {"chunk_warn_ratio": 0},
        {"chunk_error_ratio": 1.1},
        {"chunk_warn_ratio": 0.9, "chunk_error_ratio": 0.8},
    ],
)
def test_invalid_constructor_values(overrides: dict[str, object]) -> None:
    with pytest.raises(FeistelConfigError):
        FeistelConfig(**cast(Any, OPTIONS | overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"chunk_bits": (4, "4")},
        {"alphabet": 123},
        {"output_length": "4"},
        {"secret_key": "key"},
        {"rounds": "4"},
        {"description": None},
        {"chunk_warn_ratio": "0.5"},
        {"chunk_error_ratio": "1.0"},
    ],
)
def test_malformed_constructor_values_raise_type_error(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(TypeError):
        FeistelConfig(**cast(Any, OPTIONS | overrides))

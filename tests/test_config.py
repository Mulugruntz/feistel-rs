from dataclasses import FrozenInstanceError, is_dataclass
from typing import Any, cast

import pytest

from feistelcipher import FeistelConfig, FeistelConfigError

VALID_OPTIONS = {
    "chunk_bits": (4, 4),
    "alphabet": "0123456789",
    "output_length": 4,
    "secret_key": b"private-test-key",
    "rounds": 4,
    "description": "test format",
    "chunk_warn_ratio": 1.0,
    "chunk_error_ratio": 1.0,
}


def test_public_config_is_dataclass() -> None:
    assert is_dataclass(FeistelConfig)


def test_config_is_frozen(standard_config: FeistelConfig) -> None:
    with pytest.raises(FrozenInstanceError):
        cast(Any, standard_config).rounds = 5


def test_positional_constructor_preserves_field_order() -> None:
    config = FeistelConfig(
        (4, 4), "0123456789", 4, b"private-test-key", 4, "label", 0.9, 1.0
    )

    assert (
        config.chunk_bits,
        config.alphabet,
        config.output_length,
        config.secret_key,
        config.rounds,
        config.description,
        config.chunk_warn_ratio,
        config.chunk_error_ratio,
    ) == ((4, 4), "0123456789", 4, b"private-test-key", 4, "label", 0.9, 1.0)


def test_constructor_normalizes_list_widths_to_tuple() -> None:
    config = FeistelConfig(
        chunk_bits=cast(Any, [4, 4]),
        alphabet="0123456789",
        output_length=4,
        secret_key=b"private-test-key",
    )

    assert config.chunk_bits == (4, 4)
    assert isinstance(config.chunk_bits, tuple)


def test_constructor_snapshots_mutable_width_list() -> None:
    widths = [4, 4]
    config = FeistelConfig(
        chunk_bits=cast(Any, widths),
        alphabet="0123456789",
        output_length=4,
        secret_key=b"private-test-key",
    )

    widths[0] = 8

    assert config.chunk_bits == (4, 4)


def test_config_repr_and_str_redact_secret(standard_config: FeistelConfig) -> None:
    assert "test key" not in repr(standard_config)
    assert "test key" not in str(standard_config)


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"chunk_bits": ()}, id="empty-widths"),
        pytest.param({"chunk_bits": (-1, 3)}, id="negative-width"),
        pytest.param({"chunk_bits": (3,)}, id="odd-total-width"),
        pytest.param({"alphabet": "aa"}, id="duplicate-alphabet-character"),
        pytest.param({"alphabet": "a"}, id="alphabet-too-small"),
        pytest.param({"output_length": 3}, id="output-length-too-short"),
        pytest.param({"rounds": 3}, id="rounds-too-low"),
        pytest.param({"rounds": 100}, id="rounds-too-high"),
        pytest.param({"chunk_warn_ratio": 0}, id="warning-threshold-zero"),
        pytest.param({"chunk_error_ratio": 1.1}, id="error-threshold-too-high"),
        pytest.param(
            {"chunk_warn_ratio": 0.9, "chunk_error_ratio": 0.8},
            id="warning-threshold-exceeds-error",
        ),
        pytest.param({"chunk_bits": (100,)}, id="alphabet-capacity-too-small"),
    ],
)
def test_invalid_config_values_raise_config_error(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(FeistelConfigError):
        FeistelConfig(**cast(Any, VALID_OPTIONS | overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"chunk_bits": (4, "4")}, id="non-integer-width"),
        pytest.param({"alphabet": 123}, id="non-string-alphabet"),
        pytest.param({"output_length": "4"}, id="non-integer-output-length"),
        pytest.param({"secret_key": "key"}, id="non-bytes-key"),
        pytest.param({"rounds": "4"}, id="non-integer-rounds"),
        pytest.param({"description": None}, id="non-string-description"),
        pytest.param({"chunk_warn_ratio": "0.5"}, id="non-numeric-warning-threshold"),
        pytest.param({"chunk_error_ratio": "1.0"}, id="non-numeric-error-threshold"),
    ],
)
def test_malformed_config_field_types_raise_type_error(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(TypeError):
        FeistelConfig(**cast(Any, VALID_OPTIONS | overrides))

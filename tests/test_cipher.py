from typing import Any, cast

import pytest

from feistelcipher import (
    FeistelCipher,
    FeistelConfig,
    FeistelConfigError,
    FeistelDecodeError,
    FeistelEncodeError,
    FeistelError,
)

LEGACY_VECTORS = [
    pytest.param((0,), "6SERU", id="legacy-one-chunk-zero"),
    pytest.param((1,), "72KTL", id="legacy-one-chunk-one"),
    pytest.param((123456,), "AQ1FD", id="legacy-one-chunk-middle"),
    pytest.param((16777215,), "1EJVJ", id="legacy-one-chunk-maximum"),
    pytest.param((0, 0), "3CPFQR", id="legacy-two-chunk-zero"),
    pytest.param((1, 1), "M1KVX8", id="legacy-two-chunk-small"),
    pytest.param((42, 12345), "MWS8HC", id="legacy-two-chunk-compatibility"),
    pytest.param((2047, 524287), "JHC79T", id="legacy-two-chunk-maximum"),
]


@pytest.mark.parametrize(("chunks", "expected"), LEGACY_VECTORS)
def test_legacy_encode_vectors(
    legacy_cipher: FeistelCipher, chunks: tuple[int, ...], expected: str
) -> None:
    assert legacy_cipher.encode(*chunks, encoding_length=len(expected)) == expected


@pytest.mark.parametrize(("chunks", "encoded"), LEGACY_VECTORS)
def test_legacy_decode_vectors(
    legacy_cipher: FeistelCipher, chunks: tuple[int, ...], encoded: str
) -> None:
    assert legacy_cipher.decode(encoded, num_chunks=len(chunks)) == chunks


def test_nondefault_rounds_encode_to_padded_exact_vector(
    padded_cipher: FeistelCipher,
) -> None:
    assert padded_cipher.encode(2, 3, encoding_length=4) == "006C"


def test_nondefault_rounds_padded_vector_decodes(
    padded_cipher: FeistelCipher,
) -> None:
    assert padded_cipher.decode("006C", num_chunks=2) == (2, 3)


@pytest.mark.parametrize(
    ("encoded", "expected"),
    [
        pytest.param("ZZZZZ", (9289569,), id="five-character-format"),
        pytest.param("ZZZZZZ", (1203, 93017), id="six-character-format"),
    ],
)
def test_noncanonical_identifiers_decode(
    legacy_cipher: FeistelCipher, encoded: str, expected: tuple[int, ...]
) -> None:
    assert legacy_cipher.decode(encoded, num_chunks=len(expected)) == expected


def test_noncanonical_identifier_reencodes_canonically(
    legacy_cipher: FeistelCipher,
) -> None:
    decoded = legacy_cipher.decode("ZZZZZ", num_chunks=1)

    assert legacy_cipher.encode(*decoded, encoding_length=5) != "ZZZZZ"


def test_small_domain_encodings_are_unique(small_domain_cipher: FeistelCipher) -> None:
    encoded = {
        small_domain_cipher.encode(left, right, encoding_length=4)
        for left in range(4)
        for right in range(4)
    }

    assert len(encoded) == 16


def test_small_domain_decoding_is_the_inverse(
    small_domain_cipher: FeistelCipher,
) -> None:
    for left in range(4):
        for right in range(4):
            encoded = small_domain_cipher.encode(left, right, encoding_length=4)
            assert small_domain_cipher.decode(encoded, num_chunks=2) == (left, right)


def test_wide_unicode_alphabet_round_trips(wide_cipher: FeistelCipher) -> None:
    value = (1 << 519) + 12345
    encoded = wide_cipher.encode(0, value, encoding_length=260)

    assert len(encoded) == 260
    assert wide_cipher.decode(encoded, num_chunks=2) == (0, value)


def test_zero_width_chunk_accepts_zero(wide_cipher: FeistelCipher) -> None:
    assert wide_cipher.encode(0, 0, encoding_length=260)


def test_zero_width_chunk_rejects_nonzero(wide_cipher: FeistelCipher) -> None:
    with pytest.raises(FeistelEncodeError):
        wide_cipher.encode(1, 0, encoding_length=260)


def test_encode_without_a_matching_format_fails(empty_cipher: FeistelCipher) -> None:
    with pytest.raises(FeistelConfigError):
        empty_cipher.encode(1, encoding_length=5)


def test_decode_without_a_matching_format_fails(empty_cipher: FeistelCipher) -> None:
    with pytest.raises(FeistelConfigError):
        empty_cipher.decode("00000", num_chunks=1)


def test_duplicate_format_registration_fails(
    registered_cipher: FeistelCipher, standard_config: FeistelConfig
) -> None:
    with pytest.raises(FeistelConfigError):
        registered_cipher.add_config(standard_config)


@pytest.mark.parametrize(
    "value",
    [pytest.param(-1, id="negative"), pytest.param(1 << 24, id="at-width-limit")],
)
def test_out_of_range_chunks_fail(registered_cipher: FeistelCipher, value: int) -> None:
    with pytest.raises(FeistelEncodeError):
        registered_cipher.encode(value, 0, encoding_length=4)


def test_encode_rejects_unrepresentable_output_length(
    registered_cipher: FeistelCipher,
) -> None:
    with pytest.raises(FeistelEncodeError):
        registered_cipher.encode(1, encoding_length=1 << 100)


def test_decode_rejects_unrepresentable_chunk_count(
    registered_cipher: FeistelCipher,
) -> None:
    with pytest.raises(FeistelDecodeError):
        registered_cipher.decode("00000", num_chunks=1 << 100)


def test_constructor_rejects_non_config_objects() -> None:
    invalid_config = cast(Any, object())

    with pytest.raises(TypeError, match="FeistelConfig instance"):
        FeistelCipher([invalid_config])


def test_add_config_rejects_non_config_objects(empty_cipher: FeistelCipher) -> None:
    invalid_config = cast(Any, object())

    with pytest.raises(TypeError, match="FeistelConfig instance"):
        empty_cipher.add_config(invalid_config)


def test_impossible_huge_width_fails_without_building_capacity_target() -> None:
    with pytest.raises(FeistelConfigError, match="insufficient capacity"):
        FeistelConfig(
            chunk_bits=(1 << 60,), alphabet="01", output_length=4, secret_key=b"key"
        )


@pytest.mark.parametrize(
    "exception",
    [
        pytest.param(FeistelError, id="base-error"),
        pytest.param(FeistelConfigError, id="configuration-error"),
        pytest.param(FeistelEncodeError, id="encode-error"),
        pytest.param(FeistelDecodeError, id="decode-error"),
    ],
)
def test_public_errors_inherit_from_value_error(exception: type[Exception]) -> None:
    assert issubclass(exception, ValueError)


def test_config_rejects_non_integer_chunk_width() -> None:
    with pytest.raises(TypeError):
        FeistelConfig(
            chunk_bits=cast(Any, ("1",)),
            alphabet="01",
            output_length=4,
            secret_key=b"key",
        )


def test_encode_rejects_non_integer_chunk(registered_cipher: FeistelCipher) -> None:
    with pytest.raises(TypeError):
        registered_cipher.encode(cast(Any, "1"), encoding_length=4)


def test_decode_rejects_non_string_identifier(registered_cipher: FeistelCipher) -> None:
    with pytest.raises(TypeError):
        registered_cipher.decode(cast(Any, 1), num_chunks=1)


def test_duplicate_error_is_readable_and_redacts_key(
    registered_cipher: FeistelCipher, standard_config: FeistelConfig
) -> None:
    with pytest.raises(FeistelConfigError) as error:
        registered_cipher.add_config(standard_config)

    assert "output length 4 and 2 chunks" in str(error.value)
    assert "test key" not in str(error.value)


def test_missing_format_error_is_readable(registered_cipher: FeistelCipher) -> None:
    with pytest.raises(FeistelConfigError) as error:
        registered_cipher.decode("000000", num_chunks=2)

    assert "output length 6 and 2 chunks" in str(error.value)


def test_out_of_range_error_identifies_position_and_width(
    registered_cipher: FeistelCipher,
) -> None:
    with pytest.raises(FeistelEncodeError) as error:
        registered_cipher.encode(16, 0, encoding_length=4)

    assert "position 0" in str(error.value)
    assert "width of 4 bits" in str(error.value)


def test_invalid_character_error_identifies_character_and_position(
    registered_cipher: FeistelCipher,
) -> None:
    with pytest.raises(FeistelDecodeError) as error:
        registered_cipher.decode("00x0", num_chunks=2)

    assert "U+0078" in str(error.value)
    assert "position 2" in str(error.value)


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
def test_invalid_configuration_values_raise_config_error(
    overrides: dict[str, object],
) -> None:
    options: dict[str, object] = {
        "chunk_bits": (4,),
        "alphabet": "0123456789",
        "output_length": 4,
        "secret_key": b"key",
    }

    with pytest.raises(FeistelConfigError):
        FeistelConfig(**cast(Any, options | overrides))

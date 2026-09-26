import logging
from typing import Any, ClassVar, NotRequired, TypedDict, cast

import pytest

from feistelcipher import (
    FeistelCipher,
    FeistelConfig,
    FeistelConfigError,
    FeistelDecodeError,
    FeistelEncodeError,
    FeistelError,
)

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
OLD_KEY = b"This key is a sentence that does not need to be secret."
NEW_KEY = b"This key is a sentence for static that does not need to be secret."


class ConfigOptions(TypedDict):
    chunk_bits: tuple[int, ...]
    alphabet: str
    output_length: int
    secret_key: bytes
    rounds: NotRequired[int]
    chunk_warn_ratio: NotRequired[float]
    chunk_error_ratio: NotRequired[float]


class ConfigOverrides(TypedDict, total=False):
    chunk_bits: tuple[int, ...]
    alphabet: str
    output_length: int
    secret_key: bytes
    rounds: int
    chunk_warn_ratio: float
    chunk_error_ratio: float


def configurations() -> list[FeistelConfig]:
    return [
        FeistelConfig(
            chunk_bits=(24,), alphabet=ALPHABET, output_length=5, secret_key=OLD_KEY
        ),
        FeistelConfig(
            chunk_bits=(11, 19), alphabet=ALPHABET, output_length=6, secret_key=NEW_KEY
        ),
    ]


@pytest.mark.parametrize(
    ("chunks", "text"),
    [
        ((0,), "6SERU"),
        ((1,), "72KTL"),
        ((123456,), "AQ1FD"),
        ((16777215,), "1EJVJ"),
        ((0, 0), "3CPFQR"),
        ((1, 1), "M1KVX8"),
        ((42, 12345), "MWS8HC"),
        ((2047, 524287), "JHC79T"),
    ],
)
def test_vectors(chunks: tuple[int, ...], text: str) -> None:
    cipher = FeistelCipher(configurations())
    assert cipher.encode(*chunks, encoding_length=len(text)) == text
    assert cipher.decode(text, num_chunks=len(chunks)) == chunks


def test_nondefault_rounds_and_leading_padding_vector() -> None:
    config = FeistelConfig(
        chunk_bits=(4, 4),
        alphabet="0123456789ABCDEF",
        output_length=4,
        secret_key=b"reference exact vector",
        rounds=6,
    )
    cipher = FeistelCipher([config])

    encoded = cipher.encode(2, 3, encoding_length=4)

    assert encoded == "006C"
    assert cipher.decode(encoded, num_chunks=2) == (2, 3)


def test_noncanonical() -> None:
    cipher = FeistelCipher(configurations())
    assert cipher.decode("ZZZZZ", num_chunks=1) == (9289569,)
    assert cipher.decode("ZZZZZZ", num_chunks=2) == (1203, 93017)
    assert cipher.encode(9289569, encoding_length=5) != "ZZZZZ"


def test_small_domain_bijection() -> None:
    cipher = FeistelCipher(
        [
            FeistelConfig(
                chunk_bits=(2, 2), alphabet="01", output_length=4, secret_key=b""
            )
        ]
    )
    texts = {cipher.encode(i, j, encoding_length=4) for i in range(4) for j in range(4)}
    assert len(texts) == 16
    assert {cipher.decode(text, num_chunks=2) for text in texts} == {
        (i, j) for i in range(4) for j in range(4)
    }


def test_wide_surrogates_and_zero_width() -> None:
    config = FeistelConfig(
        chunk_bits=(0, 520), alphabet="0\ud800😀1", output_length=260, secret_key=b"key"
    )
    cipher = FeistelCipher([config])
    value = (1 << 519) + 12345
    text = cipher.encode(0, value, encoding_length=260)
    assert len(text) == 260
    assert cipher.decode(text, num_chunks=2) == (0, value)
    with pytest.raises(ValueError):
        cipher.encode(1, value, encoding_length=260)


def test_errors_and_selection() -> None:
    config = configurations()[0]
    cipher = FeistelCipher()
    with pytest.raises(FeistelConfigError):
        cipher.encode(1, encoding_length=5)
    with pytest.raises(FeistelConfigError):
        cipher.decode("00000", num_chunks=1)
    cipher.add_config(config)
    with pytest.raises(FeistelConfigError):
        cipher.add_config(config)
    for value in (-1, 1 << 24):
        with pytest.raises(FeistelEncodeError):
            cipher.encode(value, encoding_length=5)
    with pytest.raises(FeistelDecodeError):
        cipher.decode("00000", num_chunks=1)
    with pytest.raises(FeistelEncodeError):
        cipher.encode(1, encoding_length=1 << 100)
    with pytest.raises(FeistelDecodeError):
        cipher.decode("00000", num_chunks=1 << 100)


def test_registration_snapshots_mutable_protocol_fields() -> None:
    class MutableConfig:
        chunk_bits: ClassVar[list[int]] = [8, 8]
        alphabet = "0123456789ABCDEF"
        output_length = 4
        secret_key = b"key"
        rounds = 4
        description = "mutable protocol"
        chunk_warn_ratio = 1.0
        chunk_error_ratio = 1.0

    config = MutableConfig()
    cipher = FeistelCipher()
    cipher.add_config(cast(Any, config))
    config.chunk_bits[:] = [4, 12]

    encoded = cipher.encode(200, 30, encoding_length=4)
    assert cipher.decode(encoded, num_chunks=2) == (200, 30)


def test_registration_rejects_incompatible_protocol_field_types() -> None:
    class InvalidConfig:
        chunk_bits: ClassVar[list[int]] = [8, 8]
        alphabet = "0123456789ABCDEF"
        output_length = "4"
        secret_key = b"key"
        rounds = 4
        description = "invalid protocol"
        chunk_warn_ratio = 1.0
        chunk_error_ratio = 1.0

    with pytest.raises(TypeError, match="output_length and rounds"):
        FeistelCipher().add_config(cast(Any, InvalidConfig()))


def test_impossible_huge_width_fails_without_building_capacity_target() -> None:
    with pytest.raises(FeistelConfigError, match="insufficient capacity"):
        FeistelConfig(
            chunk_bits=(1 << 60,), alphabet="01", output_length=4, secret_key=b"key"
        )


def test_domain_exception_hierarchy_and_invalid_inputs() -> None:
    assert issubclass(FeistelError, ValueError)
    assert issubclass(FeistelConfigError, FeistelError)
    assert issubclass(FeistelEncodeError, FeistelError)
    assert issubclass(FeistelDecodeError, FeistelError)

    with pytest.raises(TypeError):
        FeistelConfig(
            chunk_bits=cast(Any, ("1",)),
            alphabet="01",
            output_length=4,
            secret_key=b"key",
        )
    cipher = FeistelCipher()
    with pytest.raises(TypeError):
        cipher.encode(cast(Any, "1"), encoding_length=4)
    with pytest.raises(TypeError):
        cipher.decode(cast(Any, 1), num_chunks=1)


@pytest.mark.parametrize(
    "overrides",
    [
        {"chunk_bits": ()},
        {"chunk_bits": (-1, 3)},
        {"chunk_bits": (3,)},
        {"alphabet": "aa"},
        {"alphabet": "a"},
        {"output_length": 3},
        {"rounds": 3},
        {"rounds": 100},
        {"chunk_warn_ratio": 0},
        {"chunk_error_ratio": 1.1},
        {"chunk_warn_ratio": 0.9, "chunk_error_ratio": 0.8},
        {"chunk_bits": (100,)},
    ],
)
def test_invalid_config(overrides: ConfigOverrides) -> None:
    options: ConfigOptions = {
        "chunk_bits": (4,),
        "alphabet": "0123456789",
        "output_length": 4,
        "secret_key": b"key",
    }
    options.update(overrides)
    with pytest.raises(FeistelConfigError):
        FeistelConfig(**options)


def test_logging_before_validation(caplog: pytest.LogCaptureFixture) -> None:
    config = FeistelConfig(
        chunk_bits=(4, 4),
        alphabet="0123456789",
        output_length=4,
        secret_key=b"secret",
        description="test",
        chunk_warn_ratio=0.5,
        chunk_error_ratio=0.75,
    )
    cipher = FeistelCipher([config])
    with caplog.at_level(logging.WARNING):
        cipher.encode(8, 12, encoding_length=4)
        with pytest.raises(FeistelEncodeError):
            cipher.encode(16, 0, encoding_length=4)
    assert [record.levelno for record in caplog.records] == [
        logging.WARNING,
        logging.ERROR,
        logging.ERROR,
    ]
    assert all(
        "secret" not in record.message and "test" in record.message
        for record in caplog.records
    )
    assert ["50.00%", "75.00%", "100.00%"] == [
        record.message.split(" uses ", maxsplit=1)[1].split(" of ", maxsplit=1)[0]
        for record in caplog.records
    ]
    assert all(
        "add a wider format for new identifiers" in record.message
        and "keeping this format unchanged" in record.message
        for record in caplog.records
    )


def test_readable_native_errors_preserve_classes_and_redact_key() -> None:
    config = FeistelConfig(
        chunk_bits=(4, 4),
        alphabet="0123456789",
        output_length=4,
        secret_key=b"super-secret-value",
    )
    cipher = FeistelCipher([config])

    with pytest.raises(FeistelConfigError) as duplicate:
        cipher.add_config(config)
    assert "output length 4 and 2 chunks" in str(duplicate.value)
    assert "super-secret-value" not in str(duplicate.value)

    with pytest.raises(FeistelConfigError) as missing:
        cipher.decode("000000", num_chunks=2)
    assert "output length 6 and 2 chunks" in str(missing.value)

    with pytest.raises(FeistelEncodeError) as out_of_range:
        cipher.encode(16, 0, encoding_length=4)
    assert "position 0" in str(out_of_range.value)
    assert "width of 4 bits" in str(out_of_range.value)

    with pytest.raises(FeistelDecodeError) as invalid_character:
        cipher.decode("00x0", num_chunks=2)
    assert "U+0078" in str(invalid_character.value)
    assert "position 2" in str(invalid_character.value)


def test_maximum_54_bit_chunk_stays_quiet_at_default_thresholds(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = FeistelConfig(
        chunk_bits=(54,),
        alphabet="0123456789ABCDEF",
        output_length=14,
        secret_key=b"key",
    )
    cipher = FeistelCipher([config])

    with caplog.at_level(logging.WARNING):
        cipher.encode((1 << 54) - 1, encoding_length=14)

    assert caplog.records == []

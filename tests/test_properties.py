import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from feistelcipher import FeistelCipher, FeistelConfig, FeistelEncodeError

_ALPHABETS = ("01", "wxyz", "abcde", "0123456789", "éα😀Z")


@st.composite
def _valid_examples(draw, *, min_padding: int = 0, max_padding: int = 3):
    widths = draw(st.lists(st.integers(0, 64), min_size=1, max_size=5))
    if not any(widths):
        widths[0] = 2
    if sum(widths) % 2:
        widths[0] += 1

    alphabet = draw(st.sampled_from(_ALPHABETS))
    total_width = sum(widths)
    output_length = 4
    while len(alphabet) ** output_length < 1 << total_width:
        output_length += 1
    output_length += draw(st.integers(min_padding, max_padding))

    config = FeistelConfig(
        chunk_bits=tuple(widths),
        alphabet=alphabet,
        output_length=output_length,
        secret_key=draw(st.binary(max_size=32)),
        rounds=draw(st.integers(4, 12)),
    )
    chunks = tuple(
        draw(st.integers(0, (1 << width) - 1)) for width in config.chunk_bits
    )
    return config, chunks


def _encode_alphabet_value(value: int, alphabet: str, length: int) -> str:
    digits = [""] * length
    for position in range(length - 1, -1, -1):
        value, digit = divmod(value, len(alphabet))
        digits[position] = alphabet[digit]
    assert value == 0
    return "".join(digits)


@given(example=_valid_examples())
@settings(max_examples=60, deadline=None)
def test_generated_configs_round_trip_valid_chunks(
    example: tuple[FeistelConfig, tuple[int, ...]],
) -> None:
    config, chunks = example
    cipher = FeistelCipher([config])

    encoded = cipher.encode(*chunks, encoding_length=config.output_length)

    assert len(encoded) == config.output_length
    assert cipher.decode(encoded, num_chunks=len(chunks)) == chunks


@given(example=_valid_examples())
@settings(max_examples=60, deadline=None)
def test_generated_configs_reject_a_chunk_one_past_its_width(
    example: tuple[FeistelConfig, tuple[int, ...]],
) -> None:
    config, _ = example
    invalid_chunks = [0] * len(config.chunk_bits)
    invalid_chunks[0] = 1 << config.chunk_bits[0]
    cipher = FeistelCipher([config])

    with pytest.raises(FeistelEncodeError):
        cipher.encode(*invalid_chunks, encoding_length=config.output_length)


@given(example=_valid_examples(min_padding=1, max_padding=1), data=st.data())
@settings(max_examples=60, deadline=None)
def test_generated_noncanonical_values_with_equal_block_bits_decode_equally(
    example: tuple[FeistelConfig, tuple[int, ...]], data: st.DataObject
) -> None:
    config, _ = example
    block_size = 1 << sum(config.chunk_bits)
    largest_value = len(config.alphabet) ** config.output_length - block_size - 1
    value = data.draw(st.integers(0, largest_value))
    cipher = FeistelCipher([config])
    canonical = _encode_alphabet_value(value, config.alphabet, config.output_length)
    noncanonical = _encode_alphabet_value(
        value + block_size, config.alphabet, config.output_length
    )

    decoded_noncanonical = cipher.decode(
        noncanonical, num_chunks=len(config.chunk_bits)
    )
    decoded_canonical = cipher.decode(canonical, num_chunks=len(config.chunk_bits))

    assert decoded_noncanonical == decoded_canonical

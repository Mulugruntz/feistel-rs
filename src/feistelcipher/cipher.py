"""Deterministic reversible integer identifiers backed by Rust."""

import logging
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field

from feistelcipher._core import (
    FeistelConfigError,
    FeistelDecodeError,
    FeistelEncodeError,
    NativeCipher,
)

_logger = logging.getLogger("feistelcipher")


@dataclass(frozen=True)
class FeistelConfig:
    """Format settings; keep every setting and key unchanged to read old identifiers.

    ``chunk_bits`` gives widths in most-significant-first order. ``alphabet``
    contains distinct code points and ``output_length`` is at least four.
    ``secret_key`` is bytes, ``rounds`` is 4–99, and the two capacity ratios
    satisfy 0 < warning <= error <= 1. Invalid settings raise FeistelConfigError.
    """

    chunk_bits: tuple[int, ...]
    alphabet: str
    output_length: int
    secret_key: bytes = field(repr=False)
    rounds: int = 4
    description: str = ""
    chunk_warn_ratio: float = 1.0
    chunk_error_ratio: float = 1.0

    def __post_init__(self) -> None:
        if not isinstance(self.chunk_bits, (tuple, list)):
            raise TypeError("chunk_bits must be a sequence of integers")
        if not all(isinstance(width, int) for width in self.chunk_bits):
            raise TypeError("chunk widths must be integers")
        if not isinstance(self.alphabet, str) or not isinstance(self.description, str):
            raise TypeError("alphabet and description must be strings")
        if not isinstance(self.secret_key, bytes):
            raise TypeError("secret_key must be bytes")
        if not isinstance(self.output_length, int) or not isinstance(self.rounds, int):
            raise TypeError("output_length and rounds must be integers")
        if (
            any(width < 0 for width in self.chunk_bits)
            or self.output_length < 0
            or not 4 <= self.rounds <= 99
        ):
            raise FeistelConfigError("invalid width, output length or rounds")
        object.__setattr__(self, "chunk_bits", tuple(self.chunk_bits))
        try:
            self._register(NativeCipher())
        except OverflowError as error:
            raise FeistelConfigError("configuration value too large") from error

    def _register(self, cipher: NativeCipher) -> None:
        cipher.add_config(
            list(self.chunk_bits),
            [ord(char) for char in self.alphabet],
            self.output_length,
            self.secret_key,
            self.rounds,
            self.description,
            self.chunk_warn_ratio,
            self.chunk_error_ratio,
        )


class FeistelCipher:
    """A collection of configurations selected by length and number of chunks."""

    def __init__(self, configs: Iterable[FeistelConfig] = ()) -> None:
        """Register configurations, raising FeistelConfigError for duplicate keys."""
        self._cipher = NativeCipher()
        for config in configs:
            self.add_config(config)

    def add_config(self, config: FeistelConfig) -> None:
        """Register a validated configuration, rejecting duplicate selection keys."""
        if not isinstance(config, FeistelConfig):
            raise TypeError("config must be a FeistelConfig")
        config._register(self._cipher)

    def encode(self, *chunks: int, encoding_length: int) -> str:
        """Encode integer chunks; raise domain errors for invalid values or missing formats."""
        if not all(isinstance(chunk, int) for chunk in chunks):
            raise TypeError("chunks must be integers")
        if not isinstance(encoding_length, int):
            raise TypeError("encoding_length must be an integer")
        if not 0 <= encoding_length <= sys.maxsize:
            raise FeistelEncodeError("invalid encoding length")
        output, error, events = self._cipher.encode(
            [format(max(0, chunk), "x") for chunk in chunks], encoding_length
        )
        for (
            index,
            value,
            width,
            utilization,
            threshold,
            description,
            is_error,
        ) in events:
            _logger.log(
                logging.ERROR if is_error else logging.WARNING,
                "chunk %d value %s width %d utilization %s threshold %s description %s",
                index,
                int(value, 16),
                width,
                utilization,
                threshold,
                description,
            )
        if error is not None:
            raise error
        if any(chunk < 0 for chunk in chunks):
            raise FeistelEncodeError("chunk must be nonnegative")
        assert output is not None
        return "".join(map(chr, output))

    def decode(self, encoded: str, *, num_chunks: int) -> tuple[int, ...]:
        """Decode an identifier; invalid characters or missing formats raise domain errors."""
        if not isinstance(encoded, str) or not isinstance(num_chunks, int):
            raise TypeError("encoded must be a string and num_chunks an integer")
        if not 0 <= num_chunks <= sys.maxsize:
            raise FeistelDecodeError("invalid num_chunks")
        return tuple(
            int(chunk, 16)
            for chunk in self._cipher.decode(
                [ord(char) for char in encoded], num_chunks
            )
        )

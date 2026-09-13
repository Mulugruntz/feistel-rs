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
    """Describe the format used to encode and decode a group of integer chunks.

    Keep every setting, especially the secret key, unchanged to decode
    identifiers produced with this configuration. Chunk widths are ordered
    from the most-significant chunk to the least-significant chunk.

    Attributes:
        chunk_bits: Nonnegative bit width for each chunk, in most-significant-
            first order. The widths must have a positive, even total.
        alphabet: String of distinct Unicode code points used for the encoded
            identifier. It must contain at least two characters.
        output_length: Number of alphabet characters in each identifier. It
            must be at least four and provide enough capacity for all chunks.
        secret_key: Bytes used by the deterministic round function. Keep it
            private and unchanged when decoding existing identifiers.
        rounds: Number of Feistel rounds, from 4 through 99. Defaults to 4.
        description: Human-readable label included in capacity log records;
            do not put secrets here. Defaults to an empty string.
        chunk_warn_ratio: Utilization ratio at which a chunk starts producing
            warning-level logs. Defaults to 1.0.
        chunk_error_ratio: Utilization ratio at which a chunk starts producing
            error-level logs. Defaults to 1.0.

    Raises:
        TypeError: If a field has an incompatible Python type.
        FeistelConfigError: If the values do not describe a valid format.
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
        """Validate the settings and store chunk widths as an immutable tuple."""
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
        """Register these settings with a native cipher instance."""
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
    """Encode and decode integer chunks using registered format configurations.

    A configuration is selected by the encoded identifier length and the
    number of chunks. Keep old configurations registered when identifiers
    created with them still need to be decoded.
    """

    def __init__(self, configs: Iterable[FeistelConfig] = ()) -> None:
        """Create a cipher and register its initial configurations.

        Args:
            configs: Configurations to register. The default creates an empty
                cipher that can be populated with :meth:`add_config`.

        Raises:
            TypeError: If an item is not a :class:`FeistelConfig`.
            FeistelConfigError: If a configuration is invalid or duplicates
                another configuration's output-length and chunk-count key.
        """
        self._cipher = NativeCipher()
        for config in configs:
            self.add_config(config)

    def add_config(self, config: FeistelConfig) -> None:
        """Register a format configuration.

        Args:
            config: Format to add to this cipher.

        Raises:
            TypeError: If ``config`` is not a :class:`FeistelConfig`.
            FeistelConfigError: If the format is invalid or its output-length
                and chunk-count key is already registered.
        """
        if not isinstance(config, FeistelConfig):
            raise TypeError("config must be a FeistelConfig")
        config._register(self._cipher)

    def encode(self, *chunks: int, encoding_length: int) -> str:
        """Encode integer chunks as a deterministic identifier.

        A capacity report is a diagnostic record created when a chunk's
        utilization reaches a configured threshold. Utilization is the chunk
        value divided by ``2**width``. Reports are written to the
        ``feistelcipher`` logger: warning-threshold reports use warning level,
        and error-threshold reports use error level. An error-level report is
        still only a log record; it is not itself an exception or an
        unsuccessful encoding.

        Reports are emitted before chunk widths are validated. Consequently,
        an error-level report may be logged immediately before this method
        raises for an out-of-range chunk. Decoding does not produce capacity
        reports.

        Args:
            *chunks: Nonnegative integer values, ordered to match
                ``chunk_bits`` from most significant to least significant.
            encoding_length: Number of characters in the encoded identifier.
                Together with the number of chunks, this selects a registered
                configuration.

        Returns:
            The encoded identifier as a string.

        Raises:
            TypeError: If a chunk or ``encoding_length`` is not an integer.
            FeistelConfigError: If no configuration matches the requested
                output length and number of chunks.
            FeistelEncodeError: If the output length is invalid or a chunk is
                negative or does not fit its configured width.
        """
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
        """Decode an identifier into its original integer chunks.

        The encoded string length and ``num_chunks`` select the registered
        configuration. Decoding accepts noncanonical strings whose numeric
        value exceeds the configured block size; excess high bits are
        discarded, so re-encoding the result may produce a different string.

        Args:
            encoded: Identifier to decode. Every character must occur in the
                selected configuration's alphabet.
            num_chunks: Number of integer chunks to return.

        Returns:
            The decoded chunks as a tuple in most-significant-first order.

        Raises:
            TypeError: If ``encoded`` is not a string or ``num_chunks`` is not
                an integer.
            FeistelConfigError: If no configuration matches the identifier
                length and requested number of chunks.
            FeistelDecodeError: If the chunk count is invalid or the string
                contains a character outside the selected alphabet.
        """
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

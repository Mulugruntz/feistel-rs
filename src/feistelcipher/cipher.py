"""Deterministic reversible integer identifiers backed by Rust."""

import logging
import sys
from collections.abc import Iterable
from typing import Literal, overload

from feistelcipher._config import FeistelConfig as DataclassConfig
from feistelcipher._config import FeistelConfigProtocol, register_config
from feistelcipher._core import (
    FeistelDecodeError,
    FeistelEncodeError,
    NativeCipher,
)

try:
    from feistelcipher._pydantic_config import FeistelConfig
except ModuleNotFoundError as error:
    if error.name != "pydantic":
        raise
    FeistelConfig = DataclassConfig

_logger = logging.getLogger("feistelcipher")


class FeistelCipher:
    """Encode and decode integer chunks using registered format configurations.

    A configuration is selected by the encoded identifier length and the
    number of chunks. Keep old configurations registered when identifiers
    created with them still need to be decoded.
    """

    def __init__(self, configs: Iterable[FeistelConfigProtocol] = ()) -> None:
        """Create a cipher and register its initial configurations.

        Args:
            configs: Configurations to register. The default creates an empty
                cipher that can be populated with :meth:`add_config`.

        Raises:
            TypeError: If an item does not provide the required fields or has
                a field of an incompatible type.
            FeistelConfigError: If a configuration is invalid or duplicates
                another configuration's output-length and chunk-count key.
        """
        self._cipher = NativeCipher()
        for config in configs:
            self.add_config(config)

    def add_config(self, config: FeistelConfigProtocol) -> None:
        """Register a format configuration.

        Args:
            config: Format to add to this cipher.

        Raises:
            TypeError: If ``config`` lacks a required field or has a field of
                an incompatible type.
            FeistelConfigError: If the format is invalid or its output-length
                and chunk-count key is already registered.
        """
        if not isinstance(config, FeistelConfigProtocol):
            raise TypeError("config must provide all FeistelConfigProtocol fields")
        register_config(config, self._cipher)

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
                "format %s chunk %d value %s uses %.2f%% of its %d-bit capacity "
                "(threshold %.2f%%); add a wider format for new identifiers, "
                "keeping this format unchanged",
                description,
                index,
                int(value, 16),
                utilization * 100,
                width,
                threshold * 100,
            )
        if error is not None:
            raise error
        if any(chunk < 0 for chunk in chunks):
            raise FeistelEncodeError("chunk must be nonnegative")
        assert output is not None
        return "".join(map(chr, output))

    @overload
    def decode(self, encoded: str, *, num_chunks: Literal[1]) -> tuple[int]: ...

    @overload
    def decode(self, encoded: str, *, num_chunks: Literal[2]) -> tuple[int, int]: ...

    @overload
    def decode(
        self, encoded: str, *, num_chunks: Literal[3]
    ) -> tuple[int, int, int]: ...

    @overload
    def decode(
        self, encoded: str, *, num_chunks: Literal[4]
    ) -> tuple[int, int, int, int]: ...

    @overload
    def decode(self, encoded: str, *, num_chunks: int) -> tuple[int, ...]: ...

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

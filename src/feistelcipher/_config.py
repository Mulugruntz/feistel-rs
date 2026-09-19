"""Configuration protocol and dependency-free implementation."""

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from feistelcipher._core import FeistelConfigError, NativeCipher


@runtime_checkable
class FeistelConfigProtocol(Protocol):
    """Fields required to register an identifier format.

    Implementations need only provide these attributes; they do not need to
    inherit from this protocol. Values are validated when registered.
    """

    @property
    def chunk_bits(self) -> tuple[int, ...]: ...
    @property
    def alphabet(self) -> str: ...
    @property
    def output_length(self) -> int: ...
    @property
    def secret_key(self) -> bytes: ...
    @property
    def rounds(self) -> int: ...
    @property
    def description(self) -> str: ...
    @property
    def chunk_warn_ratio(self) -> float: ...
    @property
    def chunk_error_ratio(self) -> float: ...


@dataclass(frozen=True)
class FeistelConfig:
    """Describe the format used to encode and decode integer chunks.

    Keep the settings and secret key unchanged to decode existing identifiers.

    Attributes:
        chunk_bits: Nonnegative widths, most significant first, with a
            positive even total. Lists are converted to tuples.
        alphabet: At least two distinct Unicode code points.
        output_length: Identifier length, at least four and large enough for
            the chunk widths.
        secret_key: Bytes used by the round function; keep them private.
        rounds: Number of Feistel rounds, from 4 through 99. Defaults to 4.
        description: Human-readable label in capacity logs; omit secrets.
            Defaults to empty.
        chunk_warn_ratio: Warning utilization threshold. Defaults to 1.0.
        chunk_error_ratio: Error utilization threshold. Defaults to 1.0.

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
        """Validate settings and store chunk widths as an immutable tuple."""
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
        register_config(self, NativeCipher())


def register_config(config: FeistelConfigProtocol, cipher: NativeCipher) -> None:
    """Register a validated configuration, translating native overflows."""
    try:
        cipher.add_config(
            list(config.chunk_bits),
            [ord(char) for char in config.alphabet],
            config.output_length,
            config.secret_key,
            config.rounds,
            config.description,
            config.chunk_warn_ratio,
            config.chunk_error_ratio,
        )
    except OverflowError as error:
        raise FeistelConfigError("configuration value too large") from error

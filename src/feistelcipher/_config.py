"""Configuration for deterministic identifier formats."""

from dataclasses import dataclass, field

from feistelcipher._core import FeistelConfigError, NativeCipher
from feistelcipher._core import _validate_config as _validate_native_config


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
        chunk_bits = tuple(self.chunk_bits)
        if not all(isinstance(width, int) for width in chunk_bits):
            raise TypeError("chunk widths must be integers")
        if not isinstance(self.alphabet, str) or not isinstance(self.description, str):
            raise TypeError("alphabet and description must be strings")
        if not isinstance(self.secret_key, bytes):
            raise TypeError("secret_key must be bytes")
        if not isinstance(self.output_length, int) or not isinstance(self.rounds, int):
            raise TypeError("output_length and rounds must be integers")
        if not isinstance(self.chunk_warn_ratio, (int, float)) or not isinstance(
            self.chunk_error_ratio, (int, float)
        ):
            raise TypeError("capacity ratios must be numbers")
        if (
            any(width < 0 for width in chunk_bits)
            or self.output_length < 0
            or not 4 <= self.rounds <= 99
        ):
            raise FeistelConfigError("invalid width, output length or rounds")
        try:
            chunk_warn_ratio = float(self.chunk_warn_ratio)
            chunk_error_ratio = float(self.chunk_error_ratio)
        except OverflowError as error:
            raise FeistelConfigError("configuration value too large") from error

        object.__setattr__(self, "chunk_bits", chunk_bits)
        object.__setattr__(self, "chunk_warn_ratio", chunk_warn_ratio)
        object.__setattr__(self, "chunk_error_ratio", chunk_error_ratio)
        try:
            _validate_native_config(*_native_config_args(self))
        except OverflowError as error:
            raise FeistelConfigError("configuration value too large") from error


def _native_config_args(
    config: FeistelConfig,
) -> tuple[list[int], list[int], int, bytes, int, str, float, float]:
    return (
        list(config.chunk_bits),
        [ord(char) for char in config.alphabet],
        config.output_length,
        config.secret_key,
        config.rounds,
        config.description,
        config.chunk_warn_ratio,
        config.chunk_error_ratio,
    )


def register_config(config: FeistelConfig, cipher: NativeCipher) -> None:
    """Register a validated configuration, translating native overflows."""
    if not isinstance(config, FeistelConfig):
        raise TypeError("config must be a FeistelConfig instance")
    try:
        cipher.add_config(*_native_config_args(config))
    except OverflowError as error:
        raise FeistelConfigError("configuration value too large") from error

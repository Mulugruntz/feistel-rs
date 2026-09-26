"""Configuration protocol and dependency-free implementation."""

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from feistelcipher._core import FeistelConfigError, NativeCipher
from feistelcipher._core import _validate_config as _validate_native_config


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
class _ConfigSnapshot:
    chunk_bits: tuple[int, ...]
    alphabet: str
    output_length: int
    secret_key: bytes = field(repr=False)
    rounds: int = 4
    description: str = ""
    chunk_warn_ratio: float = 1.0
    chunk_error_ratio: float = 1.0


def _snapshot_config(config: FeistelConfigProtocol) -> _ConfigSnapshot:
    """Check Python field types and copy configuration values immutably."""
    chunk_bits = config.chunk_bits
    alphabet = config.alphabet
    output_length = config.output_length
    secret_key = config.secret_key
    rounds = config.rounds
    description = config.description
    chunk_warn_ratio = config.chunk_warn_ratio
    chunk_error_ratio = config.chunk_error_ratio

    if not isinstance(chunk_bits, (tuple, list)):
        raise TypeError("chunk_bits must be a sequence of integers")
    chunk_bits = tuple(chunk_bits)
    if not all(isinstance(width, int) for width in chunk_bits):
        raise TypeError("chunk widths must be integers")
    if not isinstance(alphabet, str) or not isinstance(description, str):
        raise TypeError("alphabet and description must be strings")
    if not isinstance(secret_key, bytes):
        raise TypeError("secret_key must be bytes")
    if not isinstance(output_length, int) or not isinstance(rounds, int):
        raise TypeError("output_length and rounds must be integers")
    if not isinstance(chunk_warn_ratio, (int, float)) or not isinstance(
        chunk_error_ratio, (int, float)
    ):
        raise TypeError("capacity ratios must be numbers")
    if (
        any(width < 0 for width in chunk_bits)
        or output_length < 0
        or not 4 <= rounds <= 99
    ):
        raise FeistelConfigError("invalid width, output length or rounds")
    try:
        chunk_warn_ratio = float(chunk_warn_ratio)
        chunk_error_ratio = float(chunk_error_ratio)
    except OverflowError as error:
        raise FeistelConfigError("configuration value too large") from error

    return _ConfigSnapshot(
        chunk_bits,
        alphabet,
        output_length,
        secret_key,
        rounds,
        description,
        chunk_warn_ratio,
        chunk_error_ratio,
    )


def _native_config_args(
    config: _ConfigSnapshot,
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
        snapshot = _snapshot_config(self)
        for name in (
            "chunk_bits",
            "alphabet",
            "output_length",
            "secret_key",
            "rounds",
            "description",
            "chunk_warn_ratio",
            "chunk_error_ratio",
        ):
            object.__setattr__(self, name, getattr(snapshot, name))
        try:
            _validate_native_config(*_native_config_args(snapshot))
        except OverflowError as error:
            raise FeistelConfigError("configuration value too large") from error


def register_config(config: FeistelConfigProtocol, cipher: NativeCipher) -> None:
    """Register an owned configuration snapshot, translating native overflows."""
    snapshot = _snapshot_config(config)
    try:
        cipher.add_config(*_native_config_args(snapshot))
    except OverflowError as error:
        raise FeistelConfigError("configuration value too large") from error

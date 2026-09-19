"""Optional Pydantic-backed configuration."""

from pydantic import BaseModel, ConfigDict, Field

from feistelcipher._config import FeistelConfig as DataclassConfig


class FeistelConfig(BaseModel):
    """Describe the format used to encode and decode integer chunks.

    Keep the settings and secret key unchanged to decode existing identifiers.
    This frozen Pydantic model accepts the same arguments as the dataclass.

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

    Pydantic's ``model_validate`` wraps invalid values in its own
    ``ValidationError`` instead of raising ``FeistelConfigError`` directly.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    chunk_bits: tuple[int, ...]
    alphabet: str
    output_length: int
    secret_key: bytes = Field(repr=False)
    rounds: int = 4
    description: str = ""
    chunk_warn_ratio: float = 1.0
    chunk_error_ratio: float = 1.0

    def __init__(
        self,
        chunk_bits: tuple[int, ...],
        alphabet: str,
        output_length: int,
        secret_key: bytes,
        rounds: int = 4,
        description: str = "",
        chunk_warn_ratio: float = 1.0,
        chunk_error_ratio: float = 1.0,
    ) -> None:
        """Validate the configuration and initialize the Pydantic model."""
        config = DataclassConfig(
            chunk_bits,
            alphabet,
            output_length,
            secret_key,
            rounds,
            description,
            chunk_warn_ratio,
            chunk_error_ratio,
        )
        super().__init__(
            chunk_bits=config.chunk_bits,
            alphabet=config.alphabet,
            output_length=config.output_length,
            secret_key=config.secret_key,
            rounds=config.rounds,
            description=config.description,
            chunk_warn_ratio=config.chunk_warn_ratio,
            chunk_error_ratio=config.chunk_error_ratio,
        )

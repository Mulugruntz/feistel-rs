"""Private type declarations for the PyO3 extension module."""

class FeistelError(ValueError): ...

class FeistelConfigError(FeistelError):
    """Invalid, duplicate, or missing cipher format configuration."""

class FeistelEncodeError(FeistelError):
    """Invalid encoding length or input chunk."""

class FeistelDecodeError(FeistelError):
    """Invalid decoding length or encoded character."""

def _validate_config(
    chunk_bits: list[int],
    alphabet: list[int],
    output_length: int,
    secret_key: bytes,
    rounds: int,
    description: str,
    chunk_warn_ratio: float,
    chunk_error_ratio: float,
) -> None: ...

class NativeCipher:
    """Low-level native cipher used internally by the Python wrapper."""

    def __init__(self) -> None: ...
    def add_config(
        self,
        chunk_bits: list[int],
        alphabet: list[int],
        output_length: int,
        secret_key: bytes,
        rounds: int,
        description: str,
        chunk_warn_ratio: float,
        chunk_error_ratio: float,
    ) -> None: ...
    def encode(
        self, chunks: list[str], encoding_length: int
    ) -> tuple[
        list[int] | None,
        BaseException | None,
        list[tuple[int, str, int, float, float, str, bool]],
    ]:
        """Return output, an optional exception, and capacity report tuples.

        Each report is ordered as ``(chunk_index, value_hex, width,
        utilization, threshold, description, is_error)``. ``is_error`` selects
        error-level rather than warning-level logging; it does not necessarily
        indicate that encoding failed. The public Python wrapper consumes these
        tuples and writes log records instead of returning them to callers.
        """

    def decode(self, encoded: list[int], num_chunks: int) -> list[str]: ...

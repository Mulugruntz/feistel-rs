class NativeCipher:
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
        str | None,
        list[tuple[int, str, int, float, float, str, bool]],
    ]: ...
    def decode(self, encoded: list[int], num_chunks: int) -> list[str]: ...

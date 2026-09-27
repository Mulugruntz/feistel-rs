import pytest

from feistelcipher import FeistelCipher, FeistelConfig


@pytest.fixture
def standard_config() -> FeistelConfig:
    return FeistelConfig(
        chunk_bits=(4, 4),
        alphabet="0123456789",
        output_length=4,
        secret_key=b"test key",
    )


@pytest.fixture
def empty_cipher() -> FeistelCipher:
    return FeistelCipher()


@pytest.fixture
def registered_cipher(standard_config: FeistelConfig) -> FeistelCipher:
    return FeistelCipher([standard_config])


@pytest.fixture
def legacy_configs() -> list[FeistelConfig]:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    return [
        FeistelConfig(
            chunk_bits=(24,),
            alphabet=alphabet,
            output_length=5,
            secret_key=b"This key is a sentence that does not need to be secret.",
        ),
        FeistelConfig(
            chunk_bits=(11, 19),
            alphabet=alphabet,
            output_length=6,
            secret_key=b"This key is a sentence for static that does not need to be secret.",
        ),
    ]


@pytest.fixture
def legacy_cipher(legacy_configs: list[FeistelConfig]) -> FeistelCipher:
    return FeistelCipher(legacy_configs)


@pytest.fixture
def padded_config() -> FeistelConfig:
    return FeistelConfig(
        chunk_bits=(4, 4),
        alphabet="0123456789ABCDEF",
        output_length=4,
        secret_key=b"reference exact vector",
        rounds=6,
    )


@pytest.fixture
def padded_cipher(padded_config: FeistelConfig) -> FeistelCipher:
    return FeistelCipher([padded_config])


@pytest.fixture
def small_domain_cipher() -> FeistelCipher:
    config = FeistelConfig(
        chunk_bits=(2, 2), alphabet="01", output_length=4, secret_key=b""
    )
    return FeistelCipher([config])


@pytest.fixture
def wide_cipher() -> FeistelCipher:
    config = FeistelConfig(
        chunk_bits=(0, 520),
        alphabet="0\ud800😀1",
        output_length=260,
        secret_key=b"key",
    )
    return FeistelCipher([config])


@pytest.fixture
def capacity_config() -> FeistelConfig:
    return FeistelConfig(
        chunk_bits=(4, 4),
        alphabet="0123456789",
        output_length=4,
        secret_key=b"capacity secret",
        description="capacity test",
        chunk_warn_ratio=0.5,
        chunk_error_ratio=0.75,
    )


@pytest.fixture
def capacity_cipher(capacity_config: FeistelConfig) -> FeistelCipher:
    return FeistelCipher([capacity_config])


@pytest.fixture
def maximum_width_cipher() -> FeistelCipher:
    config = FeistelConfig(
        chunk_bits=(54,),
        alphabet="0123456789ABCDEF",
        output_length=14,
        secret_key=b"key",
    )
    return FeistelCipher([config])

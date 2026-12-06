from dataclasses import is_dataclass
from importlib import metadata, resources

import feistel
from feistel import FeistelCipher


def test_distribution_name() -> None:
    assert metadata.metadata("feistel-rs")["Name"] == "feistel-rs"


def test_distribution_contains_typing_marker() -> None:
    package = resources.files(feistel)

    assert package.joinpath("py.typed").is_file()


def test_distribution_contains_core_stub() -> None:
    package = resources.files(feistel)

    assert package.joinpath("_core.pyi").is_file()


def test_public_config_is_dataclass() -> None:
    assert is_dataclass(feistel.FeistelConfig)


def test_public_config_is_frozen() -> None:
    assert feistel.FeistelConfig.__dataclass_params__.frozen


def test_public_api_encodes_compatibility_vector(legacy_cipher: FeistelCipher) -> None:
    assert legacy_cipher.encode(42, 12345, encoding_length=6) == "MWS8HC"


def test_public_api_decodes_compatibility_vector(legacy_cipher: FeistelCipher) -> None:
    assert legacy_cipher.decode("MWS8HC", num_chunks=2) == (42, 12345)

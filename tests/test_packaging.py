from dataclasses import is_dataclass
from importlib import resources

import feistelcipher


def test_distribution_contains_typing_files() -> None:
    package = resources.files(feistelcipher)
    assert package.joinpath("py.typed").is_file()
    assert package.joinpath("_core.pyi").is_file()


def test_public_config_is_the_stable_dataclass() -> None:
    assert is_dataclass(feistelcipher.FeistelConfig)
    assert feistelcipher.FeistelConfig.__dataclass_params__.frozen


def test_public_api_compatibility_vector() -> None:
    config = feistelcipher.FeistelConfig(
        chunk_bits=(11, 19),
        alphabet="123456789ABCDEFGHJKLMNPQRSTUVWXYZ",
        output_length=6,
        secret_key=b"This key is a sentence for static that does not need to be secret.",
        rounds=4,
    )
    cipher = feistelcipher.FeistelCipher([config])
    assert cipher.encode(42, 12345, encoding_length=6) == "MWS8HC"
    assert cipher.decode("MWS8HC", num_chunks=2) == (42, 12345)

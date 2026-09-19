import os
import subprocess
import sys
from types import SimpleNamespace
from typing import Any, cast, get_type_hints

import pytest

from feistelcipher import (
    FeistelCipher,
    FeistelConfig,
    FeistelConfigError,
    FeistelConfigProtocol,
)

FIELDS = {
    "chunk_bits": tuple[int, ...],
    "alphabet": str,
    "output_length": int,
    "secret_key": bytes,
    "rounds": int,
    "description": str,
    "chunk_warn_ratio": float,
    "chunk_error_ratio": float,
}
OPTIONS = {
    "chunk_bits": (4, 4),
    "alphabet": "0123456789",
    "output_length": 4,
    "secret_key": b"private-test-key",
    "rounds": 4,
    "description": "structural config",
    "chunk_warn_ratio": 1.0,
    "chunk_error_ratio": 1.0,
}


def assert_round_trip(config: FeistelConfigProtocol) -> None:
    cipher = FeistelCipher([config])
    encoded = cipher.encode(3, 5, encoding_length=4)
    assert len(encoded) == 4
    assert cipher.decode(encoded, num_chunks=2) == (3, 5)


def test_pydantic_backend() -> None:
    pydantic = pytest.importorskip("pydantic")
    assert issubclass(FeistelConfig, pydantic.BaseModel)
    assert_round_trip(FeistelConfig((4, 4), "0123456789", 4, b"key"))
    model_type = cast(Any, FeistelConfig)
    model = model_type.model_validate(OPTIONS)
    assert model.model_dump()["chunk_bits"] == (4, 4)
    assert_round_trip(model)
    with pytest.raises(pydantic.ValidationError) as error:
        model_type.model_validate(OPTIONS | {"rounds": 3})
    assert "private-test-key" not in str(error.value)


def test_dataclass_fallback_subprocess() -> None:
    script = """
import builtins
import dataclasses
import sys
import pytest

original_import = builtins.__import__
blocked = []

def block_pydantic(name, *args, **kwargs):
    if name == 'pydantic' or name.startswith('pydantic.'):
        blocked.append(name)
        raise ModuleNotFoundError("No module named 'pydantic'", name='pydantic')
    return original_import(name, *args, **kwargs)

builtins.__import__ = block_pydantic
from feistelcipher import FeistelConfig
assert blocked, 'the Pydantic import was not attempted'
assert dataclasses.is_dataclass(FeistelConfig)
raise SystemExit(pytest.main([
    sys.argv[1], '-q', '-p', 'no:cacheprovider',
    '-k', 'not test_dataclass_fallback_subprocess and not test_pydantic_backend',
]))
"""
    env = os.environ.copy()
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-c", script, __file__],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_public_protocol_properties() -> None:
    for name, expected_type in FIELDS.items():
        descriptor = vars(FeistelConfigProtocol)[name]
        assert isinstance(descriptor, property)
        assert descriptor.fset is None
        assert get_type_hints(descriptor.fget)["return"] == expected_type


@pytest.mark.parametrize("widths", [(4, 4), [4, 4]])
def test_constructor_positional_widths_and_secret_redaction(widths: object) -> None:
    config = FeistelConfig(
        cast(Any, widths), "0123456789", 4, b"private-test-key", 4, "label", 0.9, 1.0
    )
    assert config.chunk_bits == (4, 4)
    assert isinstance(config.chunk_bits, tuple)
    assert config.description == "label"
    assert config.secret_key == b"private-test-key"
    assert "private-test-key" not in repr(config)
    assert "private-test-key" not in str(config)
    assert isinstance(config, FeistelConfigProtocol)
    assert_round_trip(config)


@pytest.mark.parametrize(
    "overrides",
    [
        {"chunk_bits": ()},
        {"chunk_bits": (-1, 3)},
        {"chunk_bits": (3,)},
        {"alphabet": "aa"},
        {"output_length": 3},
        {"rounds": 3},
        {"chunk_warn_ratio": 0},
        {"chunk_error_ratio": 1.1},
        {"chunk_warn_ratio": 0.9, "chunk_error_ratio": 0.8},
    ],
)
def test_invalid_constructor_values(overrides: dict[str, object]) -> None:
    with pytest.raises(FeistelConfigError):
        FeistelConfig(**cast(Any, OPTIONS | overrides))


def test_structural_config_is_accepted() -> None:
    config = SimpleNamespace(**OPTIONS)
    assert isinstance(config, FeistelConfigProtocol)
    assert_round_trip(config)
    cipher = FeistelCipher()
    cipher.add_config(config)
    assert cipher.decode(cipher.encode(3, 5, encoding_length=4), num_chunks=2) == (3, 5)
    config.secret_key = b"different key"
    config.alphabet = "01"
    assert cipher.decode(cipher.encode(3, 5, encoding_length=4), num_chunks=2) == (3, 5)


@pytest.mark.parametrize("missing", FIELDS)
def test_missing_structural_fields_raise_type_error(missing: str) -> None:
    options = OPTIONS.copy()
    del options[missing]
    with pytest.raises(TypeError):
        FeistelCipher([SimpleNamespace(**options)])


@pytest.mark.parametrize(
    "overrides",
    [
        {"chunk_bits": "4,4"},
        {"chunk_bits": (4, "4")},
        {"alphabet": 123},
        {"output_length": "4"},
        {"secret_key": "key"},
        {"rounds": "4"},
        {"description": None},
        {"chunk_warn_ratio": "0.5"},
        {"chunk_error_ratio": "1.0"},
    ],
)
def test_malformed_structural_fields_raise_type_error(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(TypeError):
        FeistelCipher().add_config(SimpleNamespace(**(OPTIONS | overrides)))


@pytest.mark.parametrize(
    "overrides",
    [
        {"chunk_bits": ()},
        {"chunk_bits": (-1, 3)},
        {"chunk_bits": (3,)},
        {"alphabet": "aa"},
        {"output_length": 3},
        {"rounds": 3},
        {"chunk_warn_ratio": 0},
        {"chunk_error_ratio": 1.1},
        {"chunk_warn_ratio": 0.9, "chunk_error_ratio": 0.8},
    ],
)
def test_invalid_structural_values_raise_config_error(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(FeistelConfigError):
        FeistelCipher().add_config(SimpleNamespace(**(OPTIONS | overrides)))

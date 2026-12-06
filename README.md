# feistel-rs

[![feistel-rs 1.0.0](https://img.shields.io/badge/feistel--rs-1.0.0-blue)](https://github.com/Mulugruntz/feistel-rs)
[![PyPI version](https://img.shields.io/pypi/v/feistel-rs?label=PyPI)](https://pypi.org/project/feistel-rs/)

Turn one or more integers into a fixed-length string and back using a
Rust-backed Feistel network.

**Release status:** This branch prepares version `1.0.0`. The PyPI badge
shows the latest published version, if available. Before switching an existing
application, verify compatibility with its actual formats and keys.

## Installation and compatibility

The Python metadata requires Python 3.14 or newer. CI is configured to exercise
Python 3.14 on Linux, macOS and Windows; later Python versions and platform
architectures are not yet verified. Building from source needs a current stable
Rust toolchain supporting edition 2024 and Maturin. Once published on PyPI,
install with `python -m pip install feistel-rs`. Before publication, run
`uv build` and install the resulting wheel from `dist/` with
`python -m pip install <wheel-file>`.

`FeistelConfig` is a frozen dataclass with strict input types: it validates
configuration values but does not coerce strings or other values into the
annotated types. Applications that use Pydantic for settings can validate their
own settings model, then pass its values to `FeistelConfig`; Pydantic is not a
runtime dependency of this package. If code previously called
`FeistelConfig.model_validate(...)`, move that call to the application's
Pydantic settings model and construct `FeistelConfig` from its validated fields.

## Intended usage

This example uses a toy format with two chunks and a four-character alphabet:

```python
from feistel import FeistelCipher, FeistelConfig

config = FeistelConfig(
    chunk_bits=(5, 7),
    alphabet="wxyz",
    output_length=6,
    secret_key=b"example key for the README",
)
cipher = FeistelCipher([config])
encoded = cipher.encode(17, 93, encoding_length=6)
assert len(encoded) == 6
assert cipher.decode(encoded, num_chunks=2) == (17, 93)
```

Chunks are packed most-significant first before the Feistel permutation. The
first chunk uses the upper five bits; shifting it left by seven leaves room
for the second chunk:

```python
packed = (17 << 7) | 93
assert packed == 2_269
```

The identifier is the fixed-length alphabet encoding of the permuted value,
not a direct encoding of `packed`.

`FeistelConfig` takes nonempty `chunk_bits` of nonnegative widths with a
positive even total; `alphabet` must contain at least two distinct code points
and no duplicates. `output_length` must be at least four and provide sufficient
alphabet capacity for the entire block. `secret_key` is bytes, `rounds` defaults
to 4 and must be between 4 and 99, and `description` defaults to an empty
string. `chunk_warn_ratio` and `chunk_error_ratio` default to 1.0; both must be
greater than zero and at most one, with warning at most error.

`FeistelCipher` accepts a sequence of configurations, or can be
created empty and extended with `add_config`. Configurations are selected by
output length and chunk count. Invalid or duplicate configuration values and
missing selected formats raise `FeistelConfigError`. Invalid encoded characters
and invalid decode lengths raise `FeistelDecodeError`; invalid encode lengths
and out-of-range chunks raise `FeistelEncodeError`. These errors all inherit
from `FeistelError`, which inherits from `ValueError` for compatibility with
existing `ValueError` handlers. Incompatible argument types raise `TypeError`.
Decode returns a tuple even for one chunk.

`FeistelCipher` accepts `FeistelConfig` instances only. If configuration data
comes from another class or settings model, validate it at that boundary and
construct a `FeistelConfig` from its fields before registering it. Construction
checks the field types and format rules, and copies list-valued `chunk_bits` to
an immutable tuple.

Before encoding, the cipher checks each chunk's capacity utilization, meaning
the chunk value divided by `2` raised to that chunk's configured width. A
capacity report (sometimes called an event) is a diagnostic record for one
chunk that has reached a configured threshold. It includes the zero-based
chunk index, value, width, utilization, threshold, and configuration
description. Python does not return these records: it writes them to the
`feistel` logger. A chunk that reaches the error threshold gets an
error-level log; otherwise, one that reaches the warning threshold gets a
warning-level log. Threshold checks are inclusive, and the error threshold
takes precedence if both are reached.

An error-level capacity log is not itself an exception and does not mean that
encoding failed. Capacity reports are written before the cipher checks whether
each value fits its configured width, so an out-of-range chunk can produce an
error-level log and then raise `FeistelEncodeError`. Decoding emits no capacity
logs. Do not put secret keys in descriptions or logs.

## Format evolution and security

### Expand a format without breaking old identifiers

In the toy format above, the second chunk has seven bits, so `127` is its
largest value. To encode `128` and leave room for growth, give it nine bits.
The first chunk stays at five bits, so the new block is 14 bits wide (the
total must be even). Each character in the four-symbol alphabet holds two
bits, so the new format needs seven characters instead of six.

```python
wider_config = FeistelConfig(
    chunk_bits=(5, 9),
    alphabet=config.alphabet,
    output_length=7,
    secret_key=config.secret_key,
)
cipher.add_config(wider_config)

new_id = cipher.encode(17, 128, encoding_length=7)
assert cipher.decode(new_id, num_chunks=2) == (17, 128)
assert cipher.decode(encoded, num_chunks=2) == (17, 93)  # Old six-character ID
```

Keep both configurations registered. New writes choose seven characters
explicitly; reads use the identifier's length and `num_chunks` to find the
right format. Don't edit the old format in place: reading IDs already issued
requires the original alphabet order, widths, rounds, output length and exact
key, including any environment-specific key value.

### Security and noncanonical identifiers

Decode deliberately accepts noncanonical alphabet strings whose numeric value
exceeds the block domain, discarding the excess bits; re-encoding may yield a
different string.

This is deterministic reversible obfuscation, **not authenticated encryption**.
Equal inputs produce equal identifiers, small domains can be enumerated, and
modified identifiers may decode to other values. Example keys are not secret.
Do not use identifiers as authorization credentials or rely on confidentiality,
integrity or tamper detection; use established cryptographic primitives for
those properties.

## Development and release

Install `uv`, a Rust toolchain, and Python 3.14, then run:

```sh
uv sync --python 3.14
uv run pytest --cov=feistel --cov-report=term-missing
uv run --no-sync ruff format --check src/feistel tests
uv run --no-sync ruff check src/feistel tests
uv run --no-sync ty check src/feistel tests
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo install cargo-llvm-cov
cargo llvm-cov --fail-under-lines 80
uv build
```

Python coverage uses `pytest-cov` with an 80% line threshold; it cannot measure
Rust. Rust coverage uses `cargo-llvm-cov` with a separate 80% line threshold.
These are configured gates, not claims that current coverage meets them. The
CI workflow also installs the built wheel and source distribution outside the
source tree and runs the packaging and public-API smoke tests. Wheel installation
does not require Rust; building the source distribution does.

Rust tests exercise the PyO3 adapter by embedding Python, so Python 3.14 must be
installed and discoverable by PyO3 when running `cargo test` or `cargo llvm-cov`.
If needed, set `PYO3_PYTHON` to the interpreter path. For Python installations
outside the system library search path, add the directory containing the Python
shared library to `PATH` on Windows or `LD_LIBRARY_PATH` on Linux.

The committed `uv.lock` and `Cargo.lock` files pin development dependencies.
The Rust crate exposes an `rlib` target; its standalone API still needs release
validation.
The project is licensed under the MIT License; see [`LICENSE`](LICENSE).

Before publishing, confirm the version matches in both manifests and lockfiles,
rerun the checks on the release commit, and smoke-test the exact wheels and
source distribution you intend to upload. Publish the reviewed artifacts
explicitly, for example with `uv publish dist/*`, using credentials from the
publishing environment, never from the repository. CI does not publish
automatically.
# FeistelCipher

**Status: under development.** The API and wire format have not yet been
validated for release. Do not rely on this package for existing identifiers
until the compatibility and distribution tests pass.

## Installation and compatibility

The Python metadata requires Python 3.14 or newer. CI is configured to exercise
Python 3.14 on Linux, macOS and Windows; later Python versions and platform
architectures are not yet verified. Building from source needs a current stable
Rust toolchain supporting edition 2024 and Maturin. Install a published wheel
with `python -m pip install feistelcipher`, or install a locally built wheel
with `python -m pip install path/to/feistelcipher.whl`. No release is currently
promised, and installation from source also needs Rust.

Pydantic integration is optional: install `feistelcipher[pydantic]` to use
Pydantic 2. When Pydantic is importable, `FeistelConfig` is a frozen Pydantic
`BaseModel`; otherwise it is a frozen dataclass. Both accept the same arguments,
perform the same configuration checks, and hide the key in their representation.
Direct construction uses the same domain exceptions in either case. Pydantic's
`model_validate` wraps invalid values in its own `ValidationError`.
Only a missing Pydantic package triggers the fallback; a broken Pydantic install
is not silently ignored.

## Intended usage

This example uses a toy format with two chunks and a four-character alphabet:

```python
from feistelcipher import FeistelCipher, FeistelConfig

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

`FeistelCipher` also accepts any object implementing `FeistelConfigProtocol`:
provide all eight configuration attributes shown above, including the fields
with defaults. No inheritance or private registration method is required. The
cipher validates a snapshot of the fields on registration, so later changes to
the original object do not alter registered formats.

Before encoding, the cipher checks each chunk's capacity utilization, meaning
the chunk value divided by `2` raised to that chunk's configured width. A
capacity report (sometimes called an event) is a diagnostic record for one
chunk that has reached a configured threshold. It includes the zero-based
chunk index, value, width, utilization, threshold, and configuration
description. Python does not return these records: it writes them to the
`feistelcipher` logger. A chunk that reaches the error threshold gets an
error-level log; otherwise, one that reaches the warning threshold gets a
warning-level log. Threshold checks are inclusive, and the error threshold
takes precedence if both are reached.

An error-level capacity log is not itself an exception and does not mean that
encoding failed. Capacity reports are written before the cipher checks whether
each value fits its configured width, so an out-of-range chunk can produce an
error-level log and then raise `FeistelEncodeError`. Decoding emits no capacity
logs. Do not put secret keys in descriptions or logs.

## Format evolution and security

Keep the original alphabet, widths, rounds, output length and exact key,
including any environment-specific key value, to read existing identifiers.
Never widen or otherwise edit a format in place: the same identifier would then
decode to different chunks. To expand a format, register a new configuration
with a different output-length and chunk-count lookup key, keep the old
configuration registered for reads, and select the new format for writes with
its `encoding_length`. Decode deliberately accepts
noncanonical alphabet strings whose numeric value exceeds the block domain,
discarding the excess bits; re-encoding may yield a different string.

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
uv run pytest --cov=feistelcipher --cov-report=term-missing
uv sync --python 3.14 --extra pydantic
uv run --no-sync ruff format --check src/feistelcipher tests
uv run --no-sync ruff check src/feistelcipher tests
uv run --no-sync ty check src/feistelcipher tests
uv run --no-sync pytest --cov=feistelcipher --cov-report=term-missing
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

The committed `uv.lock` and `Cargo.lock` files pin development dependencies.
The Rust crate exposes an `rlib` target; its standalone API still needs release
validation.
No license has been selected; obtain the copyright holder's choice before
redistribution or publication.

For a release, first complete and validate both APIs, select a license,
choose and review a version in both manifests, and rerun all gates
and artifact smoke tests. Review the wheel and source distribution before
publishing explicitly, for example with `uv publish dist/*`; provide credentials
through the publishing environment, never in the repository. CI does not
publish automatically.
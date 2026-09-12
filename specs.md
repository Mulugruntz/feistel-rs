# Clean-room specification: reversible integer identifiers

Implement a standalone Rust library with Python bindings that reproduces the wire format below; round trips alone are not sufficient evidence of compatibility. The Rust core owns the cipher and format logic; the Python package exposes it as an independently installable library. Neither layer may depend on FastAPI, application settings, or a particular validation library.

## Rust and Python architecture

Use the existing PyO3 and Maturin mixed-project layout: the extension is `feistelcipher._core`, and the `feistelcipher` Python package explicitly exports `FeistelConfig` and `FeistelCipher`. Keep the Rust core callable without Python and separate from the PyO3 adapter, with an `rlib` target as well as the extension's `cdylib`. The Rust-facing API may use idiomatic collections, error types and `Result`; it must support the same wire format and configuration semantics. Python calls must delegate to the Rust implementation rather than maintain a second cipher implementation.

Preserve Python's arbitrary-precision integer behavior: use arbitrary-precision unsigned arithmetic in the core for chunks, blocks, masks, base conversion and capacity checks, and handle negative Python integers before conversion. Do not silently truncate at a native integer boundary. Support zero-width chunks (only value zero is valid), non-byte-aligned halves and halves wider than 256 bits. For the latter, use the available digest prefix of at most 32 bytes exactly as specified below, without extending the digest or rejecting the configuration solely for its width. Reject invalid Python inputs with the specified exceptions rather than panicking or allowing integer conversion overflow to change valid results.

Treat alphabet characters and output length as Python string code points, not UTF-8 bytes or grapheme clusters. Preserve alphabet order, case-sensitive matching and duplicate detection, including non-ASCII characters. Ensure the binding handles Python strings consistently with these rules, including lone surrogate code points, without lossy conversion; the Rust core's character representation must be capable of representing them.

Expose capacity events from the core so that the binding sends them through Python's standard `logging` system at the required levels. Do not print messages or rely on Rust-only logging that Python applications cannot capture. Preserve event order, one event per qualifying chunk, and reporting before range validation. Rust callers must also be able to receive equivalent events without requiring Python.

Use Python type annotations or a shipped `.pyi` stub for the public binding API, and include a `py.typed` marker in the distribution. Apply Rust types and signatures to the Rust implementation; Python-specific typing requirements apply to Python code and stubs, not Rust syntax.

## Public behavior

Provide a configuration object and a cipher with an interface equivalent to:

```python
config = FeistelConfig(
    chunk_bits=(5, 7),
    alphabet="wxyz",
    output_length=6,
    secret_key=b"example key",
    rounds=4,
    description="example",
    chunk_warn_ratio=0.9,
    chunk_error_ratio=0.95,
)
cipher = FeistelCipher([config])
encoded = cipher.encode(17, 93, encoding_length=6)
assert cipher.decode(encoded, num_chunks=2) == (17, 93)
```

An empty cipher may be created and configurations added later with `add_config(config)`. Index configurations by `(output_length, number_of_chunks)`; reject duplicate keys with `ValueError`. Encoding selects by `(encoding_length, len(chunks))`; decoding selects by `(len(encoded), num_chunks)`. Raise `ValueError` if no configuration matches. Decode returns a tuple, including for one chunk.

Configuration fields and defaults: `description=""`, required nonempty `chunk_bits`, required `alphabet`, required `output_length` (at least 4), required byte-string `secret_key`, `rounds=4` (4 through 99 inclusive), and `chunk_warn_ratio=chunk_error_ratio=1.0`. Ratios must be greater than zero and at most one, with warning no greater than error. The sum of chunk widths must be even. The output alphabet and length must have capacity for the entire block: `len(alphabet) ** output_length >= 2 ** sum(chunk_bits)`. No minimum key length is enforced.

Require nonnegative integer widths, a positive even total width, and an alphabet of at least two distinct characters with no duplicates. SHA-256 provides at most 32 digest bytes, even if a half-block is wider than 256 bits. Avoid such configurations for interoperable use.

## Wire format

All integer-to-byte conversions below are unsigned and big-endian. The same key is used in every round, with the round number incorporated into the message; there is no key derivation or final extra swap.

1. For each chunk in order, require `0 <= value < 2 ** width`, then concatenate its fixed-width binary representation, first chunk most significant. Equivalently, start at zero and repeatedly shift left by the next width and OR in that chunk. Reject an out-of-range value with `ValueError`. For example, widths `(5, 7)` and values `(17, 93)` produce `2269`.
2. Let `n = sum(chunk_bits)`, `h = n // 2`, and `mask = (1 << h) - 1`. Split the packed integer into `L = (x >> h) & mask` and `R = x & mask`.
3. For each round number `i` from zero through `rounds - 1`, compute a round function from the **current** `R`:
   - Serialize `R` in exactly `(h + 7) // 8` bytes, followed by `i` in exactly one byte.
   - Compute HMAC-SHA256 with `secret_key` over those bytes.
   - Take the first `(h + 7) // 8` digest bytes, interpret them as a big-endian integer, then AND with `mask`. For a non-byte-aligned half, this keeps the *low* `h` bits of that prefix, not its high bits.
   - Simultaneously replace `(L, R)` with `(R, L XOR round_function)`.
4. Combine as `(L << h) | R`. Convert to base `len(alphabet)` using alphabet indices as digits, most significant digit first. Pad to exactly `output_length` characters on the left using `alphabet[0]`.

To decode, validate every character against the selected alphabet; reject any unknown characters with `ValueError`. Accumulate its base-N integer from left to right. Split it into two `h`-bit halves **with masks**, thereby discarding any bits above the block width. For rounds in descending order, evaluate the same round function using the current left half and recover the prior halves as `(R XOR F(L, i), L)`. Combine the recovered halves, then extract chunks from the least significant end using the widths in reverse order, returning them in original order.

The mask on decode is a compatibility quirk: alphabet strings whose numeric value is at least `2 ** n` are accepted and decode like their value modulo `2 ** n`. They need not be canonical, and re-encoding their decoded values can yield a different string. Character matching is case-sensitive.

## Capacity reporting and evolution

Before packing on encode, calculate each chunk's utilization as `value / (2 ** width)`. For each chunk independently, log at error level when utilization is at least `chunk_error_ratio`; otherwise log at warning level when it is at least `chunk_warn_ratio`. Emit at most one message per chunk; include its index, value, width, utilization, threshold, and description. This check occurs before range validation, so an invalid high value may be logged and then rejected. Default thresholds do not fire for valid values. No capacity logs are emitted on decode.

Keep old configurations unchanged when expanding a format: add another configuration with a different lookup key, usually a longer output and wider chunks, and use that length for new writes. Retain the old key, alphabet, widths, rounds, and secret bytes for reading existing identifiers. A changed environment-specific key produces a different format.

## Compatibility vectors

The exact legacy configurations and expected identifiers are kept in
[`tests/test_cipher.py`](tests/test_cipher.py). Check encoding and decoding
against those fixed values, including the noncanonical decode cases.

Also test missing and duplicate configurations, invalid characters, negative and overflowing chunks, invalid configuration constraints, threshold boundaries and error-over-warning precedence, fixed-width padding, odd half-byte widths, and simultaneous old/new formats. Exhaustively test a small even-width domain for bijection; test representative maximum values and deterministic repeated encoding. Test that decoded noncanonical strings need not re-encode identically.

## Independent library deliverables

Deliver both a reusable Rust crate and the Python distribution described below. Keep the public Rust API documented and return structured errors instead of panicking on invalid user input. Translate missing or duplicate configurations, invalid configuration values, invalid characters and out-of-range chunks to Python `ValueError` as specified; preserve normal Python type errors for incompatible argument types. Neither API may expose secret key bytes in debug representations, exception messages or logs.

Deliver a complete, independently usable Python distribution, not just the cipher implementation. Keep the public API small and explicitly export the configuration and cipher types. Use descriptive names for variables, parameters, and functions; prefer clear control flow and small, focused functions over unexplained abbreviations. Annotate all public APIs and internal function signatures, including return types; avoid unnecessary `Any` and type suppressions. Check the package with `ty` and resolve reported issues rather than silencing them without justification. Select and document a supported Python version range, and test the stated range in CI.

### Documentation and usage

Write a README covering installation, supported Python versions, a complete copy-pasteable import and encode/decode example, configuration fields and constraints, exceptions, logging, and format evolution. Explain that existing identifiers require their original configuration and environment-specific key, and describe the noncanonical decode behavior and security boundary. Include development, test, type-check, build, and release commands. Document all public classes, methods, and configuration fields with useful docstrings describing parameters, return values, and relevant errors; explain non-obvious wire-format decisions in focused comments. Do not expose keys in logs or suggest the example keys provide security.

### Tests and quality gates

Exercise the core directly with Rust tests and exercise the installed Python-facing API with Python tests. Run the fixed vectors and noncanonical decoding checks through both interfaces, and test the binding's arbitrary-size integers, Unicode code points, exceptions, tuple return type and Python logging. Include a block with a half wider than 256 bits, zero-width chunks and values beyond native integer widths. Test that the wheel contains the typing marker and stubs, if used. Measure coverage of the Rust core as well as Python-facing behavior, and document the coverage tools and thresholds separately; Python-only coverage is not evidence of Rust coverage.

Implement automated tests for the referenced compatibility vectors and the edge cases above, including both encoding and decoding against known outputs. Test public API validation, configuration selection, logging contents and levels, and the documentation's usage example. Add property-based or parametrized coverage for valid inputs, plus an exhaustive small-domain bijection test; round-trip tests must supplement, not replace, fixed vectors. Measure coverage and set a meaningful project threshold that covers core encoding, decoding, validation, and error paths; do not weaken tests or exclude behavior merely to meet it.

### Packaging and CI

Use Maturin as the Python build backend and PyO3 for the binding, retaining the existing `feistelcipher._core` module layout. Keep the supported Python versions, PyO3 ABI features, Maturin configuration and published wheels mutually consistent; the existing `requires-python` is the minimum until deliberately changed and verified. Declare Rust dependencies in `Cargo.toml`, keep `Cargo.lock` and `uv.lock` for reproducible development and CI, and ensure the source distribution contains the Rust sources and manifests needed to build the extension. Document the required Rust toolchain and how to build and test each interface. The clean-install smoke test must install the built wheel without relying on the source tree or a Rust compiler.

In CI, additionally run `cargo fmt --check`, `cargo clippy` with warnings treated as errors, and Rust tests and coverage. Build wheels for the documented Python versions and supported platforms, or explicitly document any platform restrictions; test the actual wheel and the source distribution build. Retain the Python formatting, lint, `ty`, test and coverage gates below for the Python package and stubs.

Use `uv` to manage the project and development dependencies, with a `pyproject.toml` declaring package metadata, Python compatibility, a build backend, and runtime dependencies. Produce both a wheel and source distribution, include the README and license in the distribution, and keep application-specific dependencies out of the library. Document a repeatable `uv` setup and commit a lockfile for development and CI. Verify the built wheel in a clean environment by installing it and running a public-API smoke test, independently of the source tree.

Provide a CI workflow that runs on pushes and pull requests, installs dependencies with `uv`, and fails on formatting or lint errors, `ty` errors, failed tests, or insufficient coverage. Run tests across the documented Python versions, build both distribution artifacts, and perform the clean-install smoke test. Keep releases explicit: document versioning and publishing steps without embedding credentials or automatically publishing unreviewed changes.

## Security boundary

This is deterministic reversible obfuscation, not authenticated encryption: equal inputs produce equal identifiers, short domains permit enumeration, and altered strings can decode to other values. The example keys are explicitly not secret. Do not use identifiers as authorization credentials or promise confidentiality, integrity, or tamper detection; use established cryptographic primitives if those properties are required.
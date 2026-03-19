# aes_api

`aes_api` is a correctness-focused Rust implementation of the AES block cipher following FIPS 197.
It includes AES-128, AES-192, AES-256, key expansion, block encryption/decryption, and FIPS-based
tests and demos.

## What is included

- AES-128, AES-192, and AES-256 block encryption/decryption
- Key schedule support for all three key sizes
- FIPS 197 known-answer tests and round-trace coverage
- A standalone client demo crate that consumes the library through its public API

## Quick start

Run the test suite:

```bash
cargo test
```

Run the example included in the library crate:

```bash
cargo run --example aes128_demo
```

Run the final client-facing demo:

```bash
cargo run --manifest-path client_demo/Cargo.toml
```

Or run the client demo non-interactively:

```bash
cargo run --manifest-path client_demo/Cargo.toml -- --size 192 --text "hello"
```

## Project layout

- `src/`: AES implementation
- `tests/`: FIPS 197 integration tests
- `examples/`: simple in-crate examples
- `client_demo/`: standalone consumer crate showing external API usage

## Security note

This repository is currently positioned as a reference and demonstration implementation. It uses
table-based S-box lookups and is not yet presented as a hardened constant-time software AES for
production secret-handling workloads.

## GitHub upload checklist

1. Run `cargo test`
2. Run `cargo run --manifest-path client_demo/Cargo.toml`
3. Review the public README and demo output
4. Commit the repo without any `target/` build artifacts

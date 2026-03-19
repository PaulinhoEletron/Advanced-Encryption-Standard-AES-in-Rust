# Client Demo

This crate uses `aes_api` as a normal path dependency so the client can see the public API in a
separate consumer project.

## Interactive demo

Run the demo and choose one of the three AES key sizes:

```bash
cargo run --manifest-path client_demo/Cargo.toml
```

The program lets the client choose:

1. `128`, `192`, or `256` bit key size
2. plaintext up to `16` bytes

Shorter plaintext is zero-padded to one AES block before encryption, and the printed decrypted
text is trimmed back to the original input length.

## Non-interactive demo

You can also run it directly from the command line:

```bash
cargo run --manifest-path client_demo/Cargo.toml -- --size 256 --text "hello"
```

## Verification checklist

1. Run the library test suite from the repository root:

   ```bash
   cargo test
   ```

2. Run the standalone client demo:

   ```bash
   cargo run --manifest-path client_demo/Cargo.toml
   ```

# Contributing

Thanks for helping improve ChaloTrace. For changes that affect the wire format or ledger rules, open an issue first so the compatibility and security impact can be discussed.

## Development setup

- Install the stable Rust toolchain.
- Copy `.env.example` to `.env` only if you use a tool that loads it; the server does not read `.env` automatically.
- Set a unique `CHALOTRACE_ADMIN_TOKEN` of at least 32 bytes before starting the API.

Run the checks before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo package --locked --no-verify
```

Keep changes focused, add tests for behavior changes, and never commit signing keys, admin tokens, database files, or production data.

# ChaloTrace

**A Rust supply-chain provenance API for cooperatives and logistics teams, with compact Protobuf events, Ed25519 signatures, and publicly verifiable batch histories.**

ChaloTrace is a self-hosted, low-bandwidth ledger foundation. Operators enroll signer public keys, producers create a batch with its first signed checkpoint, and explicitly authorized transporters can append later events. Consumers can verify a batch history without an account.

## Features

- Small binary Protocol Buffers over ordinary HTTP; no special client transport required.
- Ed25519-signed events and a SHA-256-linked append-only history.
- Operator-managed signer enrollment, revocation, and per-batch write access.
- Safe retry semantics for resubmitting the exact same event after an intermittent connection.
- Bounded, cursor-paginated public verification with full-chain integrity checks.
- SQLite persistence and automatic, versioned schema migrations.
- A reusable Rust client, key-generation example, health/readiness endpoints, and CI checks.

## Quick start

Requirements: stable Rust and Cargo. Protobuf compiler setup is handled by the build.

```sh
git clone https://github.com/YOBAH8/ChaloTrace.git
cd ChaloTrace
cp .env.example .env
# Set CHALOTRACE_ADMIN_TOKEN in .env to the output of: openssl rand -hex 32
cargo test
cargo run
```

The API listens on `127.0.0.1:8080` and creates `chalo_trace.db` in the current directory. The server loads `.env` when present. For a network deployment, set `BIND_ADDR` as needed and terminate TLS at a trusted reverse proxy. See [`.env.example`](.env.example) for supported settings.

## First batch

In a second terminal, load the same settings and generate a signing key pair:

```sh
set -a; . ./.env; set +a
cargo run --example generate_signer
```

Store the private key securely. Register its public key with the operator token:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/admin/signers \
  -H "Authorization: Bearer $CHALOTRACE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"public_key":"<64-character-public-key-hex>","label":"producer-coop"}'
```

Submit an initial event using the sample client:

```sh
export CHALOTRACE_URL=http://127.0.0.1:8080
export CHALOTRACE_SIGNING_KEY=<64-character-private-key-hex>
cargo run --example submit_checkpoint -- honey-2026-001 harvest "Central Province, Zambia"
```

The sample prints an event hash. Verify the public batch history:

```sh
curl "http://127.0.0.1:8080/api/v1/verify/honey-2026-001"
```

Before a transporter can append, enroll that transporter's public key and grant it access to the batch. The [API guide](docs/api.md) covers signer management, offline event queues, retry behavior, pagination, and use of the Rust client from an application.

## Use from Rust

Add ChaloTrace as a dependency (path dependency while developing locally, or the published crate when available), then use `chalotrace::client::ChaloTraceClient`. Its `prepare_checkpoint`/`submit_checkpoint` methods support building and persisting signed events before network sync; `append_next` is a connected convenience method. The wire schema in [`proto/ledger.proto`](proto/ledger.proto) can also be generated for other languages and used with any HTTP client.

## Trust and deployment model

This is a self-hosted cooperative API, not a permissionless network. Admins control signer enrollment and batch grants. A signature proves possession of a registered private key, not the signer's legal identity, GPS truth, or the ethical status of goods. Protect admin and signing keys, serve remote traffic over HTTPS, and back up the database.

The service uses SQLite for a single installation. It is not designed for horizontal multi-writer scaling. `verified: true` checks all events currently stored, but a hash chain alone cannot detect deletion of its tail; publish signed head hashes to an independent audit channel when stronger tamper evidence is required.

See [CONTRIBUTING.md](CONTRIBUTING.md) to work on the project and [SECURITY.md](SECURITY.md) for deployment/security guidance.

# ChaloTrace

ChaloTrace is a lightweight, low-bandwidth supply-chain ledger API for recording and publicly verifying product journeys. It is built in Rust and accepts compact Protocol Buffers checkpoint packets over HTTP.

## What works today

- Submit signed checkpoints for a batch using `POST /api/v1/events`.
- Verify the ordered history and its hash chain using `GET /api/v1/verify/{batch_id}`.
- Verify each checkpoint with Ed25519 and link it to the preceding checkpoint with SHA-256.
- Persist checkpoints in SQLite, with a 4 KiB request-body limit and no external database service.

This is an early ledger engine, not yet a complete trust or identity system. A signature proves control of a signing key; it does not prove that the key belongs to a particular cooperative or that a reported location is truthful. Production deployments should add trusted key enrollment, authorization, key rotation/revocation, authenticated transport, and an operator audit process.

## Run locally

You need Rust and Cargo. Protobuf compiler installation is not required; the build downloads a vendored `protoc` through the build dependency.

```sh
cargo test
cargo run
```

By default the API listens on `0.0.0.0:8080` and creates `chalo_trace.db` in the current directory. Configure `BIND_ADDR` and `DATABASE_URL` to change those defaults.

## API

### Append a checkpoint

`POST /api/v1/events` accepts an `application/x-protobuf` encoded `chalotrace.v1.Checkpoint` and returns an `application/x-protobuf` `AppendCheckpointResponse`.

The first event for a batch must have `sequence = 0` and an empty `previous_hash`. Each later event increments the sequence by one and sets `previous_hash` to the prior response's `event_hash`. The event hash is the lowercase hexadecimal SHA-256 of the complete encoded `Checkpoint`.

To produce the Ed25519 signature:

1. Copy the checkpoint fields into `CheckpointSigningPayload` (all fields except `signature`).
2. Encode that message using the schema in [`proto/ledger.proto`](proto/ledger.proto).
3. Sign those encoded bytes with the producer's Ed25519 private key.
4. Put the 32-byte public key and 64-byte signature into the `Checkpoint`.

The signer is responsible for submitting valid sequence/hash links and protecting signing keys. Requests larger than 4 KiB are rejected.

### Verify a batch

`GET /api/v1/verify/{batch_id}` returns JSON with the ordered checkpoints and a `verified` boolean. Verification recomputes every event hash, checks each sequence and previous-hash link, and validates each signature. `404` means the batch is unknown; `verified: false` means stored history failed one or more checks.


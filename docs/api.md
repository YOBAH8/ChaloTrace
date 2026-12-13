# API and integration guide

All endpoints are rooted at `/api/v1`. The append endpoint accepts binary Protobuf; admin and verification endpoints use JSON. Error responses use JSON with an `error` field. The Protobuf contract is in [`../proto/ledger.proto`](../proto/ledger.proto).

## Admin access and signer setup

The server requires `CHALOTRACE_ADMIN_TOKEN` (at least 32 bytes). Send it only over a trusted connection:

```http
Authorization: Bearer <admin-token>
```

Load the same `.env` settings in your shell (`set -a; . ./.env; set +a`). Generate a signing key locally with `cargo run --example generate_signer -- ./producer.key`. The example writes a new key file with owner-only permissions on Unix and prints only the public key. Store the private key securely and register only the public key:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/admin/signers \
  -H "Authorization: Bearer $CHALOTRACE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"public_key":"<64-character-public-key-hex>","label":"producer-coop"}'
```

The first checkpoint creates a batch and makes its signer the batch owner. To let another enrolled transporter append, grant that key:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/admin/batches/honey-2026-001/signers \
  -H "Authorization: Bearer $CHALOTRACE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"public_key":"<64-character-transporter-public-key-hex>"}'
```

The admin API can revoke a signer using `DELETE /api/v1/admin/signers/{public_key}`. Revocation prevents future appends but does not erase signed history.

## Issuer attestations

Attestations are separate signed claims associated with an existing batch. An administrator enrolls an issuer public key with `POST /api/v1/admin/attestors`, and can revoke it with `DELETE /api/v1/admin/attestors/{public_key}`. Enrollment and revocation use the same bearer token and JSON shape as signer enrollment. Revoked keys cannot be re-enrolled.

An enrolled issuer signs a Protobuf `BatchAttestation` containing a claim type/value, SHA-256 digest of the evidence, optional HTTPS evidence URI, and issue/expiry times. Submit it to `POST /api/v1/attestations` as `application/x-protobuf`. Exact retries return HTTP `200`; new attestations return HTTP `201`. `GET /api/v1/batches/{batch_id}/attestations?after=<id>&limit=100` returns public, cursor-paginated attestations and their signature, issuer-active, and current-validity checks.

The signature proves that the enrolled key signed those exact fields. It does not establish the issuer's real-world identity, validate the evidence contents, or prove that the claim is true. Evidence is not uploaded or fetched by the ledger; only its digest and optional URI are recorded.

The Rust client can prepare and submit an issuer-signed attestation:

```rust,no_run
use chalotrace::client::{AttestationDetails, ChaloTraceClient};
use ed25519_dalek::SigningKey;

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let key = SigningKey::from_bytes(&[8; 32]); // Example only; load a key from secure storage.
let client = ChaloTraceClient::new("https://ledger.example", key)?;
let attestation = client.prepare_attestation(AttestationDetails {
    batch_id: "honey-2026-001",
    claim_type: "organic-certification",
    claim_value: "certificate verified",
    evidence_sha256: &"00".repeat(32),
    evidence_uri: "",
    issued_at_unix: 1_798_000_000,
    expires_at_unix: 1_801_000_000,
})?;
client.submit_attestation(&attestation).await?;
# Ok(())
# }
```

## Append and retry events

`POST /api/v1/events` requires `Content-Type: application/x-protobuf` and a signed `chalotrace.v1.Checkpoint`. The first sequence is zero with no previous hash. Later events use the current head sequence plus one and its event hash.

Exact retries of an already accepted checkpoint return the original receipt with HTTP `200`; new checkpoints return HTTP `201`. If a client loses connectivity after sending an event, it should persist and retry the *same serialized checkpoint*. Do not construct a fresh event for a retry.

The Rust client is available from the `chalotrace::client` module. For production clients, implement `CheckpointSigner` using an OS keystore or hardware-backed signer and pass it to `ChaloTraceClient::with_signer`; private key bytes need not enter the application process:

```rust,no_run
use chalotrace::client::ChaloTraceClient;
use ed25519_dalek::SigningKey;

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let key = SigningKey::from_bytes(&[7; 32]); // Example only; load a key from secure storage.
let client = ChaloTraceClient::new("https://ledger.example", key)?;
let receipt = client
    .append_next(
        "honey-2026-001",
        "harvest",
        "Central Province, Zambia",
        1_798_000_000,
    )
    .await?;
println!("sequence={}, hash={}", receipt.sequence, receipt.event_hash);
# Ok(())
# }
```

`append_next` reads the current head before signing, so it requires a connection and reports a conflict if another writer advances the batch concurrently. For offline collection, persist the current head locally, use `prepare_checkpoint` with that sequence and hash, queue the resulting Protobuf bytes, and later submit them with `submit_checkpoint`. The same queued bytes can be retried safely.

## Verify public history

`GET /api/v1/verify/{batch_id}?after=-1&limit=100` verifies the entire stored chain and returns a bounded page. `limit` is 1-500; `after` is an exclusive sequence cursor. Follow `next_after_sequence` until it is `null`. `head_sequence` and `head_hash` always describe the current ledger head. The Rust client `verify_batch` follows all pages automatically.

`verified: true` means every event currently stored was signature-valid and internally linked. It does not prove that an event is truthful or that an operator did not remove the end of the chain. For stronger audit guarantees, periodically publish signed head hashes to independent storage or auditors.

## Independent head anchoring

Install the OpenTimestamps client with `python3 -m pip install opentimestamps-client`. The `anchor_heads` example creates a versioned Protobuf manifest of all current batch IDs, sequence numbers, and head hashes, then invokes the separately installed `ots` command to timestamp it:

```sh
cargo run --example anchor_heads -- ./daily-heads.pb
ots verify ./daily-heads.pb.ots
```

The manifest is written with create-new semantics so an existing snapshot is never overwritten. The OpenTimestamps calendar receives a commitment digest rather than the manifest contents; however, keep the manifest itself private if batch identifiers or operational metadata are sensitive. Store both the manifest and proof in independent, access-controlled storage. Pending proofs may require blockchain confirmation and later upgrading before final verification. A valid proof shows that this exact manifest existed by the timestamped block; it does not prove the correctness or origin of its claims. Schedule the command according to your operational cadence; the service does not run an automatic anchoring worker.

## Status and limits

- `GET /healthz`: process liveness.
- `GET /readyz`: database readiness.
- Protobuf request body limit: 4 KiB.
- Maximum verification page: 500 checkpoints.
- Admin credentials are static per installation and take effect on restart when rotated.

## Database operations

SQLite is the default for local and single-instance use. PostgreSQL URLs are also supported (for example `postgres://user:password@host:5432/chalotrace`) and select the PostgreSQL migration set. Before a production deployment, validate migrations, concurrent appends, pooling, backup/restore, and load against the exact PostgreSQL version and infrastructure; PostgreSQL integration tests are not currently run by the default test suite.

For file-backed SQLite, run a consistent online backup with `cargo run --example backup_sqlite -- ./chalo_trace-backup.db`. The destination must be new; in-memory SQLite cannot be backed up by this command. To test restoration, stop the service and point a separate test instance at the backup file. Do not overwrite or restore on top of the live database.

For PostgreSQL, use the PostgreSQL tools for consistent backups, such as `pg_dump --format=custom --file=chalotrace.dump "$DATABASE_URL"`. Restore into a newly created, isolated database with `pg_restore --dbname="$RESTORE_DATABASE_URL" chalotrace.dump`, then start a test instance against that database and verify representative batches. Store backups encrypted and off-host, restrict access, and run restore drills regularly. Do not run restore commands against the live production database.

An opt-in PostgreSQL integration test covers migrations, concurrent appends, and verification. Point `CHALOTRACE_TEST_POSTGRES_URL` at a dedicated disposable database and run:

```sh
CHALOTRACE_TEST_POSTGRES_URL=postgres://.../chalotrace_test \
  cargo test --test postgres_integration -- --ignored
```

The test inserts a unique batch and signer and does not delete them. Use a throwaway database, not production. The default CI suite does not provision PostgreSQL and therefore does not run this test.

### Bounded verification load check

Install `oha` separately, run ChaloTrace against a disposable database with a representative batch already populated, and keep the request count and concurrency bounded:

```sh
oha --no-tui --requests 1000 --concurrency 10 \
  "http://127.0.0.1:8080/api/v1/verify/$BATCH_ID"
```

This exercises the full-chain verification read path; it is not a substitute for append/concurrency testing or capacity planning. Record the request count, concurrency, latency percentiles, errors, database version, and host resource usage. Do not run load checks against live production data until an operator has set an acceptable resource budget and rollback plan.

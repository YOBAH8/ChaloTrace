# API and integration guide

All endpoints are rooted at `/api/v1`. The append endpoint accepts binary Protobuf; admin and verification endpoints use JSON. Error responses use JSON with an `error` field. The Protobuf contract is in [`../proto/ledger.proto`](../proto/ledger.proto).

## Admin access and signer setup

The server requires `CHALOTRACE_ADMIN_TOKEN` (at least 32 bytes). Send it only over a trusted connection:

```http
Authorization: Bearer <admin-token>
```

Load the same `.env` settings in your shell (`set -a; . ./.env; set +a`). Generate a signing key locally with `cargo run --example generate_signer`. The private key is displayed once; store it securely and register only the public key:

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

## Append and retry events

`POST /api/v1/events` requires `Content-Type: application/x-protobuf` and a signed `chalotrace.v1.Checkpoint`. The first sequence is zero with no previous hash. Later events use the current head sequence plus one and its event hash.

Exact retries of an already accepted checkpoint return the original receipt with HTTP `200`; new checkpoints return HTTP `201`. If a client loses connectivity after sending an event, it should persist and retry the *same serialized checkpoint*. Do not construct a fresh event for a retry.

The Rust client is available from the `chalotrace::client` module:

```rust,no_run
use chalotrace::client::ChaloTraceClient;
use ed25519_dalek::SigningKey;

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let key = SigningKey::from_bytes(&[7; 32]); // Load from secure key storage.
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

## Status and limits

- `GET /healthz`: process liveness.
- `GET /readyz`: database readiness.
- Checkpoint request body limit: 4 KiB.
- Maximum verification page: 500 checkpoints.
- Admin credentials are static per installation and take effect on restart when rotated.

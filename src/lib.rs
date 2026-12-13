use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use prost::Message;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    Row, SqlitePool,
};
use std::str::FromStr;

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/chalotrace.v1.rs"));
}

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
}

pub fn app(pool: SqlitePool) -> Router {
    Router::new()
        .route("/api/v1/events", post(append_checkpoint))
        .route("/api/v1/verify/{batch_id}", get(verify_batch))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(AppState { pool })
}

pub async fn connect_database(url: &str) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;

    sqlx::raw_sql(include_str!("../migrations/001_initial.sql"))
        .execute(&pool)
        .await?;
    Ok(pool)
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        eprintln!("database error: {error}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database operation failed",
        )
    }
}

async fn append_checkpoint(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Response, ApiError> {
    use proto::{AppendCheckpointResponse, Checkpoint};

    let checkpoint = Checkpoint::decode(body)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid Protobuf checkpoint"))?;
    validate_checkpoint(&checkpoint)?;

    let mut tx = state.pool.begin().await?;
    let latest = sqlx::query(
        "SELECT sequence, event_hash FROM checkpoints WHERE batch_id = ? ORDER BY sequence DESC LIMIT 1",
    )
    .bind(&checkpoint.batch_id)
    .fetch_optional(&mut *tx)
    .await?;

    match latest {
        None if checkpoint.sequence != 0 || !checkpoint.previous_hash.is_empty() => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "first checkpoint must have sequence 0 and an empty previous_hash",
            ));
        }
        Some(row) => {
            let latest_sequence: i64 = row.try_get("sequence").map_err(ApiError::from)?;
            let latest_hash: String = row.try_get("event_hash").map_err(ApiError::from)?;
            if checkpoint.sequence != latest_sequence + 1 || checkpoint.previous_hash != latest_hash
            {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "checkpoint sequence or previous_hash does not match the ledger",
                ));
            }
        }
        None => {}
    }

    if !verify_signature(&checkpoint) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "checkpoint signature is invalid",
        ));
    }

    let encoded = checkpoint.encode_to_vec();
    let event_hash = hex::encode(Sha256::digest(&encoded));
    sqlx::query(
        "INSERT INTO checkpoints (batch_id, sequence, checkpoint, event_hash) VALUES (?, ?, ?, ?)",
    )
    .bind(&checkpoint.batch_id)
    .bind(checkpoint.sequence)
    .bind(encoded)
    .bind(&event_hash)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let response = AppendCheckpointResponse {
        sequence: checkpoint.sequence,
        event_hash,
    };
    Ok((
        StatusCode::CREATED,
        [("content-type", "application/x-protobuf")],
        response.encode_to_vec(),
    )
        .into_response())
}

fn validate_checkpoint(checkpoint: &proto::Checkpoint) -> Result<(), ApiError> {
    let valid_batch_id = !checkpoint.batch_id.is_empty()
        && checkpoint.batch_id.len() <= 128
        && checkpoint
            .batch_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if !valid_batch_id {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "batch_id must be 1-128 ASCII letters, digits, '-' or '_'",
        ));
    }
    if checkpoint.sequence < 0
        || checkpoint.event_type.is_empty()
        || checkpoint.event_type.len() > 32
        || checkpoint.location.len() > 128
        || checkpoint.occurred_at_unix <= 0
        || checkpoint.previous_hash.len() > 64
        || checkpoint.signer_public_key.len() != 32
        || checkpoint.signature.len() != 64
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "checkpoint has invalid field lengths or values",
        ));
    }
    Ok(())
}

fn signing_payload(checkpoint: &proto::Checkpoint) -> proto::CheckpointSigningPayload {
    proto::CheckpointSigningPayload {
        batch_id: checkpoint.batch_id.clone(),
        sequence: checkpoint.sequence,
        event_type: checkpoint.event_type.clone(),
        location: checkpoint.location.clone(),
        occurred_at_unix: checkpoint.occurred_at_unix,
        previous_hash: checkpoint.previous_hash.clone(),
        signer_public_key: checkpoint.signer_public_key.clone(),
    }
}

fn verify_signature(checkpoint: &proto::Checkpoint) -> bool {
    let Ok(key_bytes) = <[u8; 32]>::try_from(checkpoint.signer_public_key.as_slice()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&checkpoint.signature) else {
        return false;
    };
    key.verify(&signing_payload(checkpoint).encode_to_vec(), &signature)
        .is_ok()
}

#[derive(Serialize)]
struct BatchVerification {
    batch_id: String,
    verified: bool,
    checkpoints: Vec<VerifiedCheckpoint>,
}

#[derive(Serialize)]
struct VerifiedCheckpoint {
    sequence: i64,
    event_type: String,
    location: String,
    occurred_at_unix: i64,
    signer_public_key: String,
    event_hash: String,
}

async fn verify_batch(
    State(state): State<AppState>,
    Path(batch_id): Path<String>,
) -> Result<Json<BatchVerification>, ApiError> {
    let rows = sqlx::query(
        "SELECT checkpoint, event_hash FROM checkpoints WHERE batch_id = ? ORDER BY sequence",
    )
    .bind(&batch_id)
    .fetch_all(&state.pool)
    .await?;
    if rows.is_empty() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "batch not found"));
    }

    let mut expected_sequence = 0;
    let mut previous_hash = String::new();
    let mut verified = true;
    let mut checkpoints = Vec::with_capacity(rows.len());

    for row in rows {
        let encoded: Vec<u8> = row.try_get("checkpoint").map_err(ApiError::from)?;
        let stored_hash: String = row.try_get("event_hash").map_err(ApiError::from)?;
        let checkpoint = proto::Checkpoint::decode(encoded.as_slice()).map_err(|error| {
            eprintln!("stored checkpoint decode error: {error}");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored checkpoint could not be decoded",
            )
        })?;

        let calculated_hash = hex::encode(Sha256::digest(&encoded));
        let is_valid = checkpoint.batch_id == batch_id
            && checkpoint.sequence == expected_sequence
            && checkpoint.previous_hash == previous_hash
            && checkpoint.sequence >= 0
            && verify_signature(&checkpoint)
            && calculated_hash == stored_hash;
        verified &= is_valid;
        expected_sequence = checkpoint.sequence + 1;
        previous_hash = calculated_hash.clone();
        checkpoints.push(VerifiedCheckpoint {
            sequence: checkpoint.sequence,
            event_type: checkpoint.event_type,
            location: checkpoint.location,
            occurred_at_unix: checkpoint.occurred_at_unix,
            signer_public_key: hex::encode(checkpoint.signer_public_key),
            event_hash: calculated_hash,
        });
    }

    Ok(Json(BatchVerification {
        batch_id,
        verified,
        checkpoints,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed_checkpoint(
        signing_key: &SigningKey,
        sequence: i64,
        previous_hash: String,
    ) -> proto::Checkpoint {
        let mut checkpoint = proto::Checkpoint {
            batch_id: "honey-2026-001".to_owned(),
            sequence,
            event_type: if sequence == 0 {
                "harvest".to_owned()
            } else {
                "packaging".to_owned()
            },
            location: "Central Province, Zambia".to_owned(),
            occurred_at_unix: 1_798_000_000 + sequence,
            previous_hash,
            signer_public_key: signing_key.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
        };
        checkpoint.signature = signing_key
            .sign(&signing_payload(&checkpoint).encode_to_vec())
            .to_bytes()
            .to_vec();
        checkpoint
    }

    #[test]
    fn signature_covers_checkpoint_fields_and_not_signature_bytes() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let mut checkpoint = signed_checkpoint(&signing_key, 0, String::new());

        assert!(verify_signature(&checkpoint));
        checkpoint.signature[0] ^= 1;
        assert!(!verify_signature(&checkpoint));

        checkpoint.signature = signing_key
            .sign(&signing_payload(&checkpoint).encode_to_vec())
            .to_bytes()
            .to_vec();
        checkpoint.location.push_str(" changed");
        assert!(!verify_signature(&checkpoint));
    }

    #[tokio::test]
    async fn appends_and_verifies_a_signed_chain() {
        use prost::Message;

        let pool = connect_database("sqlite::memory:").await.unwrap();
        let state = State(AppState { pool });
        let signing_key = SigningKey::from_bytes(&[9; 32]);

        let first = signed_checkpoint(&signing_key, 0, String::new());
        let first_response = append_checkpoint(state.clone(), Bytes::from(first.encode_to_vec()))
            .await
            .unwrap();
        assert_eq!(first_response.status(), StatusCode::CREATED);
        let first_body = axum::body::to_bytes(first_response.into_body(), 4096)
            .await
            .unwrap();
        let first_result = proto::AppendCheckpointResponse::decode(first_body).unwrap();

        let second = signed_checkpoint(&signing_key, 1, first_result.event_hash);
        let second_response = append_checkpoint(state.clone(), Bytes::from(second.encode_to_vec()))
            .await
            .unwrap();
        assert_eq!(second_response.status(), StatusCode::CREATED);

        let Json(result) = verify_batch(state, Path("honey-2026-001".to_owned()))
            .await
            .unwrap();
        assert!(result.verified);
        assert_eq!(result.checkpoints.len(), 2);
    }
}

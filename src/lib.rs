use std::{str::FromStr, time::Duration};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use futures_util::TryStreamExt;
use prost::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    Row, SqlitePool,
};
use subtle::ConstantTimeEq;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/chalotrace.v1.rs"));
}

pub mod client;

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
    admin_token: String,
}

pub fn app(pool: SqlitePool, admin_token: impl Into<String>) -> Router {
    let state = AppState {
        pool,
        admin_token: admin_token.into(),
    };

    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(readiness))
        .route("/api/v1/events", post(append_checkpoint))
        .route("/api/v1/verify/{batch_id}", get(verify_batch))
        .route("/api/v1/admin/signers", post(register_signer))
        .route("/api/v1/admin/signers/{public_key}", delete(revoke_signer))
        .route(
            "/api/v1/admin/batches/{batch_id}/signers",
            post(grant_batch_signer),
        )
        .layer(TraceLayer::new_for_http())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(state)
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

    sqlx::migrate!("./migrations").run(&pool).await?;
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
        tracing::error!(%error, "database operation failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database operation failed",
        )
    }
}

async fn health() -> &'static str {
    "ok"
}

async fn readiness(State(state): State<AppState>) -> Result<&'static str, ApiError> {
    sqlx::query("SELECT 1").execute(&state.pool).await?;
    Ok("ready")
}

fn require_admin(headers: &HeaderMap, state: &AppState) -> Result<(), ApiError> {
    let expected = state.admin_token.as_bytes();
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::as_bytes)
        .unwrap_or_default();

    if expected.len() == supplied.len() && expected.ct_eq(supplied).unwrap_u8() == 1 {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "valid admin bearer token required",
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerRegistration {
    public_key: String,
    label: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerGrant {
    public_key: String,
}

fn decode_public_key(encoded: &str) -> Result<[u8; 32], ApiError> {
    let bytes = hex::decode(encoded).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "public_key must be 64 hexadecimal characters",
        )
    })?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "public_key must be 64 hexadecimal characters",
        )
    })?;
    VerifyingKey::from_bytes(&key_bytes).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "public_key is not a valid Ed25519 key",
        )
    })?;
    Ok(key_bytes)
}

async fn register_signer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(registration): Json<SignerRegistration>,
) -> Result<Response, ApiError> {
    require_admin(&headers, &state)?;
    let key_bytes = decode_public_key(&registration.public_key)?;
    if registration.label.trim().is_empty() || registration.label.len() > 128 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "label must contain 1-128 bytes",
        ));
    }
    let public_key = hex::encode(key_bytes);
    let result =
        sqlx::query("INSERT OR IGNORE INTO trusted_signers (public_key, label) VALUES (?, ?)")
            .bind(&public_key)
            .bind(registration.label.trim())
            .execute(&state.pool)
            .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "signer is already registered; revoked keys cannot be re-enrolled",
        ));
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "public_key": public_key })),
    )
        .into_response())
}

async fn revoke_signer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(public_key): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_admin(&headers, &state)?;
    let key_bytes = decode_public_key(&public_key)?;
    let result = sqlx::query("UPDATE trusted_signers SET active = 0 WHERE public_key = ?")
        .bind(hex::encode(key_bytes))
        .execute(&state.pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "signer not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn grant_batch_signer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(batch_id): Path<String>,
    Json(grant): Json<SignerGrant>,
) -> Result<StatusCode, ApiError> {
    require_admin(&headers, &state)?;
    validate_batch_id(&batch_id)?;
    let signer_key = hex::encode(decode_public_key(&grant.public_key)?);

    let mut tx = state.pool.begin().await?;
    let batch_exists = sqlx::query("SELECT 1 FROM batches WHERE batch_id = ?")
        .bind(&batch_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if !batch_exists {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "batch not found"));
    }

    let signer_active =
        sqlx::query("SELECT 1 FROM trusted_signers WHERE public_key = ? AND active = 1")
            .bind(&signer_key)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
    if !signer_active {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "active signer not found",
        ));
    }

    sqlx::query("INSERT OR IGNORE INTO batch_signers (batch_id, public_key) VALUES (?, ?)")
        .bind(batch_id)
        .bind(signer_key)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn append_checkpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    use proto::Checkpoint;

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if content_type.split(';').next().unwrap_or_default().trim() != "application/x-protobuf" {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/x-protobuf",
        ));
    }

    let checkpoint = Checkpoint::decode(body)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid Protobuf checkpoint"))?;
    validate_checkpoint(&checkpoint)?;

    if !verify_signature(&checkpoint) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "checkpoint signature is invalid",
        ));
    }

    let signer_key = hex::encode(&checkpoint.signer_public_key);
    let mut tx = state.pool.begin().await?;
    let signer_active =
        sqlx::query("SELECT 1 FROM trusted_signers WHERE public_key = ? AND active = 1")
            .bind(&signer_key)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
    if !signer_active {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "checkpoint signer is not enrolled or has been revoked",
        ));
    }

    let batch_exists = sqlx::query("SELECT 1 FROM batches WHERE batch_id = ?")
        .bind(&checkpoint.batch_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();

    if batch_exists {
        let signer_granted =
            sqlx::query("SELECT 1 FROM batch_signers WHERE batch_id = ? AND public_key = ?")
                .bind(&checkpoint.batch_id)
                .bind(&signer_key)
                .fetch_optional(&mut *tx)
                .await?
                .is_some();
        if !signer_granted {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "signer is not authorized for this batch",
            ));
        }
    } else if checkpoint.sequence != 0 || !checkpoint.previous_hash.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "first checkpoint must have sequence 0 and an empty previous_hash",
        ));
    }

    let encoded = checkpoint.encode_to_vec();
    let event_hash = hex::encode(Sha256::digest(&encoded));
    let existing = sqlx::query(
        "SELECT checkpoint, event_hash FROM checkpoints WHERE batch_id = ? AND sequence = ?",
    )
    .bind(&checkpoint.batch_id)
    .bind(checkpoint.sequence)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(row) = existing {
        let old_encoded: Vec<u8> = row.try_get("checkpoint").map_err(ApiError::from)?;
        let old_hash: String = row.try_get("event_hash").map_err(ApiError::from)?;
        if old_encoded == encoded && old_hash == event_hash {
            tx.commit().await?;
            return Ok(checkpoint_response(
                StatusCode::OK,
                checkpoint.sequence,
                event_hash,
            ));
        }
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "a different checkpoint already uses this batch sequence",
        ));
    }

    if checkpoint.sequence == 0 {
        let result =
            sqlx::query("INSERT OR IGNORE INTO batches (batch_id, owner_public_key) VALUES (?, ?)")
                .bind(&checkpoint.batch_id)
                .bind(&signer_key)
                .execute(&mut *tx)
                .await?;
        if result.rows_affected() == 0 {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "batch was created concurrently; retry using its current head",
            ));
        }
        sqlx::query("INSERT INTO batch_signers (batch_id, public_key) VALUES (?, ?)")
            .bind(&checkpoint.batch_id)
            .bind(&signer_key)
            .execute(&mut *tx)
            .await?;
    } else {
        let latest = sqlx::query(
            "SELECT sequence, event_hash FROM checkpoints WHERE batch_id = ? ORDER BY sequence DESC LIMIT 1",
        )
        .bind(&checkpoint.batch_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = latest else {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "batch has no checkpoint history",
            ));
        };
        let latest_sequence: i64 = row.try_get("sequence").map_err(ApiError::from)?;
        let latest_hash: String = row.try_get("event_hash").map_err(ApiError::from)?;
        if checkpoint.sequence != latest_sequence.saturating_add(1)
            || checkpoint.previous_hash != latest_hash
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "checkpoint sequence or previous_hash does not match the ledger head",
            ));
        }
    }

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

    Ok(checkpoint_response(
        StatusCode::CREATED,
        checkpoint.sequence,
        event_hash,
    ))
}

fn checkpoint_response(status: StatusCode, sequence: i64, event_hash: String) -> Response {
    let response = proto::AppendCheckpointResponse {
        sequence,
        event_hash,
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/x-protobuf")],
        response.encode_to_vec(),
    )
        .into_response()
}

fn validate_batch_id(batch_id: &str) -> Result<(), ApiError> {
    let valid = !batch_id.is_empty()
        && batch_id.len() <= 128
        && batch_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "batch_id must be 1-128 ASCII letters, digits, '-' or '_'",
        ))
    }
}

fn validate_checkpoint(checkpoint: &proto::Checkpoint) -> Result<(), ApiError> {
    validate_batch_id(&checkpoint.batch_id)?;
    let valid_event_type = !checkpoint.event_type.is_empty()
        && checkpoint.event_type.len() <= 32
        && checkpoint
            .event_type
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    let valid_hash = checkpoint.previous_hash.is_empty()
        || (checkpoint.previous_hash.len() == 64 && hex::decode(&checkpoint.previous_hash).is_ok());

    if checkpoint.sequence < 0
        || !valid_event_type
        || checkpoint.location.is_empty()
        || checkpoint.location.len() > 128
        || checkpoint.occurred_at_unix <= 0
        || !valid_hash
        || checkpoint.signer_public_key.len() != 32
        || checkpoint.signature.len() != 64
        || (checkpoint.sequence == 0 && !checkpoint.previous_hash.is_empty())
        || (checkpoint.sequence > 0 && checkpoint.previous_hash.is_empty())
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "checkpoint has invalid field lengths or values",
        ));
    }
    Ok(())
}

pub fn signing_payload(checkpoint: &proto::Checkpoint) -> proto::CheckpointSigningPayload {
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

pub fn sign_checkpoint(checkpoint: &mut proto::Checkpoint, signing_key: &SigningKey) {
    checkpoint.signer_public_key = signing_key.verifying_key().to_bytes().to_vec();
    checkpoint.signature = signing_key
        .sign(&signing_payload(checkpoint).encode_to_vec())
        .to_bytes()
        .to_vec();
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

#[derive(Debug, Deserialize, Serialize)]
pub struct VerifyQuery {
    pub after: Option<i64>,
    pub limit: Option<u16>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BatchVerification {
    pub batch_id: String,
    pub verified: bool,
    pub head_sequence: i64,
    pub head_hash: String,
    pub checkpoints: Vec<VerifiedCheckpoint>,
    pub next_after_sequence: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifiedCheckpoint {
    pub sequence: i64,
    pub event_type: String,
    pub location: String,
    pub occurred_at_unix: i64,
    pub signer_public_key: String,
    pub event_hash: String,
}

async fn verify_batch(
    State(state): State<AppState>,
    Path(batch_id): Path<String>,
    Query(query): Query<VerifyQuery>,
) -> Result<Json<BatchVerification>, ApiError> {
    validate_batch_id(&batch_id)?;
    let after = query.after.unwrap_or(-1);
    let limit = query.limit.unwrap_or(100);
    if after < -1 || !(1..=500).contains(&limit) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "after must be at least -1 and limit must be between 1 and 500",
        ));
    }

    let mut rows = sqlx::query(
        "SELECT sequence, checkpoint, event_hash FROM checkpoints WHERE batch_id = ? ORDER BY sequence",
    )
    .bind(&batch_id)
    .fetch(&state.pool);

    let mut exists = false;
    let mut verified = true;
    let mut expected_sequence = 0_i64;
    let mut previous_hash = String::new();
    let mut head_sequence = -1_i64;
    let mut head_hash = String::new();
    let mut checkpoints = Vec::with_capacity(limit as usize);
    let mut next_after_sequence = None;

    while let Some(row) = rows.try_next().await? {
        exists = true;
        let stored_sequence: i64 = row.try_get("sequence").map_err(ApiError::from)?;
        let encoded: Vec<u8> = row.try_get("checkpoint").map_err(ApiError::from)?;
        let stored_hash: String = row.try_get("event_hash").map_err(ApiError::from)?;
        let calculated_hash = hex::encode(Sha256::digest(&encoded));
        head_sequence = stored_sequence;
        head_hash = calculated_hash.clone();

        match proto::Checkpoint::decode(encoded.as_slice()) {
            Ok(checkpoint) => {
                let entry_valid = checkpoint.batch_id == batch_id
                    && checkpoint.sequence == stored_sequence
                    && checkpoint.sequence == expected_sequence
                    && checkpoint.previous_hash == previous_hash
                    && validate_checkpoint(&checkpoint).is_ok()
                    && verify_signature(&checkpoint)
                    && calculated_hash == stored_hash;
                verified &= entry_valid;

                if checkpoint.sequence > after {
                    if checkpoints.len() < limit as usize {
                        checkpoints.push(VerifiedCheckpoint {
                            sequence: checkpoint.sequence,
                            event_type: checkpoint.event_type,
                            location: checkpoint.location,
                            occurred_at_unix: checkpoint.occurred_at_unix,
                            signer_public_key: hex::encode(checkpoint.signer_public_key),
                            event_hash: calculated_hash.clone(),
                        });
                    } else if next_after_sequence.is_none() {
                        next_after_sequence = checkpoints.last().map(|entry| entry.sequence);
                    }
                }
            }
            Err(error) => {
                tracing::error!(%error, sequence = stored_sequence, "stored checkpoint is invalid");
                verified = false;
                if stored_sequence > after && checkpoints.len() >= limit as usize {
                    next_after_sequence = checkpoints.last().map(|entry| entry.sequence);
                }
            }
        }

        if stored_sequence != expected_sequence {
            verified = false;
        }
        expected_sequence = stored_sequence.saturating_add(1);
        previous_hash = calculated_hash;
    }
    drop(rows);

    if !exists {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "batch not found"));
    }

    Ok(Json(BatchVerification {
        batch_id,
        verified,
        head_sequence,
        head_hash,
        checkpoints,
        next_after_sequence,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::{HeaderValue, Request},
    };
    use tower::ServiceExt;

    const ADMIN_TOKEN: &str = "test-admin-token-with-at-least-32-bytes";

    async fn test_state() -> AppState {
        let pool = connect_database("sqlite::memory:").await.unwrap();
        AppState {
            pool,
            admin_token: ADMIN_TOKEN.to_owned(),
        }
    }

    fn admin_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer test-admin-token-with-at-least-32-bytes"),
        );
        headers
    }

    async fn register_test_signer(state: &AppState, key: &SigningKey, label: &str) {
        let response = register_signer(
            State(state.clone()),
            admin_headers(),
            Json(SignerRegistration {
                public_key: hex::encode(key.verifying_key().to_bytes()),
                label: label.to_owned(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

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
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_checkpoint(&mut checkpoint, signing_key);
        checkpoint
    }

    async fn append(state: &AppState, checkpoint: proto::Checkpoint) -> Result<Response, ApiError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );
        append_checkpoint(
            State(state.clone()),
            headers,
            Bytes::from(checkpoint.encode_to_vec()),
        )
        .await
    }

    #[test]
    fn signature_covers_checkpoint_fields() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let mut checkpoint = signed_checkpoint(&signing_key, 0, String::new());

        assert!(verify_signature(&checkpoint));
        checkpoint.signature[0] ^= 1;
        assert!(!verify_signature(&checkpoint));

        sign_checkpoint(&mut checkpoint, &signing_key);
        checkpoint.location.push_str(" changed");
        assert!(!verify_signature(&checkpoint));
    }

    #[tokio::test]
    async fn only_enrolled_signers_can_create_and_extend_a_batch() {
        let state = test_state().await;
        let signer = SigningKey::from_bytes(&[9; 32]);
        let other = SigningKey::from_bytes(&[10; 32]);
        register_test_signer(&state, &signer, "producer").await;

        let genesis = signed_checkpoint(&signer, 0, String::new());
        assert_eq!(
            append(&state, genesis.clone()).await.unwrap().status(),
            StatusCode::CREATED
        );

        let unauthorized = signed_checkpoint(&other, 1, {
            let Json(head) = verify_batch(
                State(state.clone()),
                Path("honey-2026-001".to_owned()),
                Query(VerifyQuery {
                    after: None,
                    limit: None,
                }),
            )
            .await
            .unwrap();
            head.head_hash
        });
        assert_eq!(
            append(&state, unauthorized).await.unwrap_err().status,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn retries_are_idempotent_and_batch_verification_is_paginated() {
        let state = test_state().await;
        let signer = SigningKey::from_bytes(&[11; 32]);
        register_test_signer(&state, &signer, "producer").await;

        let first = signed_checkpoint(&signer, 0, String::new());
        assert_eq!(
            append(&state, first.clone()).await.unwrap().status(),
            StatusCode::CREATED
        );
        assert_eq!(
            append(&state, first).await.unwrap().status(),
            StatusCode::OK
        );

        let Json(initial_head) = verify_batch(
            State(state.clone()),
            Path("honey-2026-001".to_owned()),
            Query(VerifyQuery {
                after: None,
                limit: None,
            }),
        )
        .await
        .unwrap();
        let second = signed_checkpoint(&signer, 1, initial_head.head_hash);
        assert_eq!(
            append(&state, second).await.unwrap().status(),
            StatusCode::CREATED
        );

        let Json(head) = verify_batch(
            State(state.clone()),
            Path("honey-2026-001".to_owned()),
            Query(VerifyQuery {
                after: Some(-1),
                limit: Some(1),
            }),
        )
        .await
        .unwrap();
        assert!(head.verified);
        assert_eq!(head.checkpoints.len(), 1);
        assert_eq!(head.checkpoints[0].sequence, 0);
        assert_eq!(head.head_sequence, 1);
        assert_eq!(head.next_after_sequence, Some(0));

        let Json(next_page) = verify_batch(
            State(state),
            Path("honey-2026-001".to_owned()),
            Query(VerifyQuery {
                after: head.next_after_sequence,
                limit: Some(1),
            }),
        )
        .await
        .unwrap();
        assert!(next_page.verified);
        assert_eq!(next_page.checkpoints[0].sequence, 1);
        assert_eq!(next_page.next_after_sequence, None);
    }

    #[tokio::test]
    async fn admin_can_grant_a_registered_transporter_to_a_batch() {
        let state = test_state().await;
        let producer = SigningKey::from_bytes(&[12; 32]);
        let transporter = SigningKey::from_bytes(&[13; 32]);
        register_test_signer(&state, &producer, "producer").await;
        register_test_signer(&state, &transporter, "transporter").await;

        let genesis = signed_checkpoint(&producer, 0, String::new());
        assert_eq!(
            append(&state, genesis).await.unwrap().status(),
            StatusCode::CREATED
        );

        let granted = grant_batch_signer(
            State(state.clone()),
            admin_headers(),
            Path("honey-2026-001".to_owned()),
            Json(SignerGrant {
                public_key: hex::encode(transporter.verifying_key().to_bytes()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(granted, StatusCode::NO_CONTENT);

        let Json(head) = verify_batch(
            State(state.clone()),
            Path("honey-2026-001".to_owned()),
            Query(VerifyQuery {
                after: None,
                limit: None,
            }),
        )
        .await
        .unwrap();
        let handoff = signed_checkpoint(&transporter, 1, head.head_hash);
        assert_eq!(
            append(&state, handoff).await.unwrap().status(),
            StatusCode::CREATED
        );
    }

    #[tokio::test]
    async fn admin_routes_reject_missing_or_invalid_tokens() {
        let state = test_state().await;
        let response = register_signer(
            State(state),
            HeaderMap::new(),
            Json(SignerRegistration {
                public_key: hex::encode([1; 32]),
                label: "producer".to_owned(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn http_api_registers_a_signer_appends_and_verifies_a_batch() {
        let pool = connect_database("sqlite::memory:").await.unwrap();
        let api = app(pool, ADMIN_TOKEN);
        let signing_key = SigningKey::from_bytes(&[14; 32]);
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());

        let unauthorized = api
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/signers")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "public_key": public_key,
                            "label": "producer"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

        let health = api
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let registered = api
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/signers")
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "public_key": public_key,
                            "label": "producer"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(registered.status(), StatusCode::CREATED);

        let checkpoint = signed_checkpoint(&signing_key, 0, String::new());
        let appended = api
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/events")
                    .header(header::CONTENT_TYPE, "application/x-protobuf")
                    .body(Body::from(checkpoint.encode_to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(appended.status(), StatusCode::CREATED);

        let verified = api
            .oneshot(
                Request::builder()
                    .uri("/api/v1/verify/honey-2026-001")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verified.status(), StatusCode::OK);
        let body = to_bytes(verified.into_body(), 4096).await.unwrap();
        let result: BatchVerification = serde_json::from_slice(&body).unwrap();
        assert!(result.verified);
        assert_eq!(result.checkpoints.len(), 1);
    }
}

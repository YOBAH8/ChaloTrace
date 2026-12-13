use std::{
    path::Path as FsPath,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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
    any::{AnyConnectOptions, AnyPoolOptions},
    migrate::Migrator,
    AnyPool, Row,
};
use subtle::ConstantTimeEq;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/chalotrace.v1.rs"));
}

pub mod client;

#[cfg(feature = "mobile-bindings")]
uniffi::setup_scaffolding!();

#[cfg(feature = "mobile-bindings")]
pub mod mobile;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DatabaseKind {
    Sqlite,
    Postgres,
}

#[derive(Clone)]
pub struct LedgerDatabase {
    pool: AnyPool,
    kind: DatabaseKind,
}

#[derive(Clone)]
struct AppState {
    database: LedgerDatabase,
    admin_token: String,
}

pub fn app(database: LedgerDatabase, admin_token: impl Into<String>) -> Router {
    let state = AppState {
        database,
        admin_token: admin_token.into(),
    };

    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(readiness))
        .route("/api/v1/events", post(append_checkpoint))
        .route("/api/v1/verify/{batch_id}", get(verify_batch))
        .route("/api/v1/admin/signers", post(register_signer))
        .route("/api/v1/admin/signers/{public_key}", delete(revoke_signer))
        .route("/api/v1/admin/attestors", post(register_attestor))
        .route(
            "/api/v1/admin/attestors/{public_key}",
            delete(revoke_attestor),
        )
        .route(
            "/api/v1/admin/batches/{batch_id}/signers",
            post(grant_batch_signer),
        )
        .route("/api/v1/attestations", post(append_attestation))
        .route(
            "/api/v1/batches/{batch_id}/attestations",
            get(list_attestations),
        )
        .layer(TraceLayer::new_for_http())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(state)
}

pub async fn connect_database(url: &str) -> Result<LedgerDatabase, sqlx::Error> {
    sqlx::any::install_default_drivers();
    let options = AnyConnectOptions::from_str(url)?;
    let kind = match options.database_url.scheme() {
        "sqlite" => DatabaseKind::Sqlite,
        "postgres" | "postgresql" => DatabaseKind::Postgres,
        _ => {
            return Err(sqlx::Error::Configuration(
                format!(
                    "unsupported database URL scheme: {}",
                    options.database_url.scheme()
                )
                .into(),
            ));
        }
    };

    let max_connections = match kind {
        DatabaseKind::Sqlite => 1,
        DatabaseKind::Postgres => 10,
    };
    let pool = AnyPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(move |connection, _metadata| {
            Box::pin(async move {
                if kind == DatabaseKind::Sqlite {
                    sqlx::query("PRAGMA foreign_keys = ON")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("PRAGMA journal_mode = WAL")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("PRAGMA busy_timeout = 5000")
                        .execute(&mut *connection)
                        .await?;
                }
                Ok(())
            })
        })
        .connect_with(options)
        .await?;

    static SQLITE_MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    static POSTGRES_MIGRATOR: Migrator = sqlx::migrate!("./migrations/postgres");
    match kind {
        DatabaseKind::Sqlite => SQLITE_MIGRATOR.run(&pool).await?,
        DatabaseKind::Postgres => POSTGRES_MIGRATOR.run(&pool).await?,
    }

    Ok(LedgerDatabase { pool, kind })
}

impl LedgerDatabase {
    pub fn is_postgres(&self) -> bool {
        self.kind == DatabaseKind::Postgres
    }

    pub async fn create_head_manifest(&self) -> Result<Vec<u8>, sqlx::Error> {
        let query = "SELECT b.batch_id, b.head_sequence, b.head_hash, c.sequence AS checkpoint_sequence, c.checkpoint, c.event_hash FROM batches b LEFT JOIN checkpoints c ON c.batch_id = b.batch_id ORDER BY b.batch_id, c.sequence";
        let mut rows = sqlx::query(query).fetch(&self.pool);
        let mut heads = Vec::new();
        let mut batch_id = None::<String>;
        let mut stored_head_sequence = -1_i64;
        let mut stored_head_hash = String::new();
        let mut expected_sequence = 0_i64;
        let mut actual_head_sequence = -1_i64;
        let mut actual_head_hash = String::new();
        let mut previous_hash = String::new();

        while let Some(row) = rows.try_next().await? {
            let row_batch_id: String = row.try_get("batch_id")?;
            if batch_id.as_deref() != Some(row_batch_id.as_str()) {
                if let Some(previous_batch_id) = batch_id.take() {
                    validate_anchor_head(
                        &previous_batch_id,
                        stored_head_sequence,
                        &stored_head_hash,
                        expected_sequence,
                        actual_head_sequence,
                        &actual_head_hash,
                    )?;
                    heads.push(proto::AnchoredBatchHead {
                        batch_id: previous_batch_id,
                        sequence: actual_head_sequence,
                        head_hash: std::mem::take(&mut actual_head_hash),
                    });
                }
                batch_id = Some(row_batch_id.clone());
                stored_head_sequence = row.try_get("head_sequence")?;
                stored_head_hash = row.try_get("head_hash")?;
                expected_sequence = 0;
                actual_head_sequence = -1;
                actual_head_hash.clear();
                previous_hash.clear();
            }

            let Some(sequence) = row.try_get::<Option<i64>, _>("checkpoint_sequence")? else {
                continue;
            };
            let encoded: Vec<u8> = row.try_get("checkpoint")?;
            let stored_event_hash: String = row.try_get("event_hash")?;
            let checkpoint = proto::Checkpoint::decode(encoded.as_slice())
                .map_err(|_| invalid_anchor_head(&row_batch_id))?;
            let calculated_hash = hex::encode(Sha256::digest(&encoded));
            let valid = checkpoint.batch_id == row_batch_id
                && checkpoint.sequence == sequence
                && sequence == expected_sequence
                && checkpoint.previous_hash == previous_hash
                && validate_checkpoint(&checkpoint).is_ok()
                && verify_signature(&checkpoint)
                && calculated_hash == stored_event_hash;
            if !valid {
                return Err(invalid_anchor_head(&row_batch_id));
            }

            expected_sequence = expected_sequence
                .checked_add(1)
                .ok_or_else(|| invalid_anchor_head(&row_batch_id))?;
            actual_head_sequence = sequence;
            actual_head_hash = calculated_hash.clone();
            previous_hash = calculated_hash;
        }

        if let Some(batch_id) = batch_id {
            validate_anchor_head(
                &batch_id,
                stored_head_sequence,
                &stored_head_hash,
                expected_sequence,
                actual_head_sequence,
                &actual_head_hash,
            )?;
            heads.push(proto::AnchoredBatchHead {
                batch_id,
                sequence: actual_head_sequence,
                head_hash: actual_head_hash,
            });
        }

        let generated_at_unix = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| sqlx::Error::Configuration(error.to_string().into()))?
                .as_secs(),
        )
        .map_err(|error| sqlx::Error::Configuration(error.to_string().into()))?;

        Ok(proto::LedgerHeadManifest {
            format_version: 1,
            generated_at_unix,
            heads,
        }
        .encode_to_vec())
    }

    pub async fn backup_sqlite(&self, destination: &FsPath) -> Result<(), sqlx::Error> {
        if self.kind != DatabaseKind::Sqlite {
            return Err(sqlx::Error::Configuration(
                "VACUUM INTO backup is only available for SQLite".into(),
            ));
        }
        let database_file: Option<String> =
            sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main'")
                .fetch_optional(&self.pool)
                .await?;
        if database_file.as_deref().is_none_or(str::is_empty) {
            return Err(sqlx::Error::Configuration(
                "VACUUM INTO backup requires a file-backed SQLite database".into(),
            ));
        }
        let destination_str = destination.to_str().ok_or_else(|| {
            sqlx::Error::Configuration("SQLite backup path must be valid UTF-8".into())
        })?;
        if destination_str.contains('\0') {
            return Err(sqlx::Error::Configuration(
                "SQLite backup path cannot contain a NUL byte".into(),
            ));
        }
        let escaped_destination = destination_str.replace('\'', "''");
        let query = format!("VACUUM INTO '{escaped_destination}'");
        sqlx::query(&query).execute(&self.pool).await?;
        Ok(())
    }
}

fn validate_anchor_head(
    batch_id: &str,
    stored_sequence: i64,
    stored_hash: &str,
    expected_sequence: i64,
    actual_sequence: i64,
    actual_hash: &str,
) -> Result<(), sqlx::Error> {
    if stored_sequence < 0
        || actual_sequence != stored_sequence
        || expected_sequence != stored_sequence.saturating_add(1)
        || actual_hash != stored_hash
    {
        return Err(invalid_anchor_head(batch_id));
    }
    Ok(())
}

fn invalid_anchor_head(batch_id: &str) -> sqlx::Error {
    sqlx::Error::Configuration(
        format!("cannot anchor batch {batch_id}: stored history failed integrity checks").into(),
    )
}

impl DatabaseKind {
    fn placeholder(self, index: usize) -> String {
        match self {
            Self::Sqlite => "?".to_owned(),
            Self::Postgres => format!("${index}"),
        }
    }

    fn placeholders(self, count: usize) -> String {
        (1..=count)
            .map(|index| self.placeholder(index))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn active_value(self) -> &'static str {
        match self {
            Self::Sqlite => "1",
            Self::Postgres => "TRUE",
        }
    }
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
    sqlx::query("SELECT 1")
        .execute(&state.database.pool)
        .await?;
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
    let query = format!(
        "INSERT INTO trusted_signers (public_key, label) VALUES ({}) ON CONFLICT DO NOTHING",
        state.database.kind.placeholders(2)
    );
    let result = sqlx::query(&query)
        .bind(&public_key)
        .bind(registration.label.trim())
        .execute(&state.database.pool)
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
    let query = format!(
        "UPDATE trusted_signers SET active = {} WHERE public_key = {}",
        match state.database.kind {
            DatabaseKind::Sqlite => "0",
            DatabaseKind::Postgres => "FALSE",
        },
        state.database.kind.placeholder(1)
    );
    let result = sqlx::query(&query)
        .bind(hex::encode(key_bytes))
        .execute(&state.database.pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "signer not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn register_attestor(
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
    let query = format!(
        "INSERT INTO trusted_attestors (public_key, label) VALUES ({}) ON CONFLICT DO NOTHING",
        state.database.kind.placeholders(2)
    );
    let result = sqlx::query(&query)
        .bind(&public_key)
        .bind(registration.label.trim())
        .execute(&state.database.pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "attestor is already registered; revoked keys cannot be re-enrolled",
        ));
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "public_key": public_key })),
    )
        .into_response())
}

async fn revoke_attestor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(public_key): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_admin(&headers, &state)?;
    let key_bytes = decode_public_key(&public_key)?;
    let query = format!(
        "UPDATE trusted_attestors SET active = {} WHERE public_key = {}",
        match state.database.kind {
            DatabaseKind::Sqlite => "0",
            DatabaseKind::Postgres => "FALSE",
        },
        state.database.kind.placeholder(1)
    );
    let result = sqlx::query(&query)
        .bind(hex::encode(key_bytes))
        .execute(&state.database.pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "attestor not found"));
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

    let mut tx = state.database.pool.begin().await?;
    let batch_exists_query = format!(
        "SELECT 1 FROM batches WHERE batch_id = {}",
        state.database.kind.placeholder(1)
    );
    let batch_exists = sqlx::query(&batch_exists_query)
        .bind(&batch_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if !batch_exists {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "batch not found"));
    }

    let signer_active_query = format!(
        "SELECT 1 FROM trusted_signers WHERE public_key = {} AND active = {}",
        state.database.kind.placeholder(1),
        state.database.kind.active_value()
    );
    let signer_active = sqlx::query(&signer_active_query)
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

    let insert_grant = format!(
        "INSERT INTO batch_signers (batch_id, public_key) VALUES ({}) ON CONFLICT DO NOTHING",
        state.database.kind.placeholders(2)
    );
    sqlx::query(&insert_grant)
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
    let mut tx = state.database.pool.begin().await?;
    let signer_active_query = format!(
        "SELECT 1 FROM trusted_signers WHERE public_key = {} AND active = {}",
        state.database.kind.placeholder(1),
        state.database.kind.active_value()
    );
    let signer_active = sqlx::query(&signer_active_query)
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

    let batch_query = format!(
        "SELECT 1 FROM batches WHERE batch_id = {}",
        state.database.kind.placeholder(1)
    );
    let batch_exists = sqlx::query(&batch_query)
        .bind(&checkpoint.batch_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();

    if batch_exists && checkpoint.sequence > 0 {
        let signer_granted_query = format!(
            "SELECT 1 FROM batch_signers WHERE batch_id = {} AND public_key = {}",
            state.database.kind.placeholder(1),
            state.database.kind.placeholder(2)
        );
        let signer_granted = sqlx::query(&signer_granted_query)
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
    } else if checkpoint.sequence != 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "first checkpoint must have sequence 0 and an empty previous_hash",
        ));
    }

    let encoded = checkpoint.encode_to_vec();
    let event_hash = hex::encode(Sha256::digest(&encoded));
    let existing_query = format!(
        "SELECT checkpoint, event_hash FROM checkpoints WHERE batch_id = {} AND sequence = {}",
        state.database.kind.placeholder(1),
        state.database.kind.placeholder(2)
    );
    let existing = sqlx::query(&existing_query)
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

    let expected_head_sequence = if checkpoint.sequence == 0 {
        if batch_exists {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "batch already has a genesis checkpoint",
            ));
        }
        let insert_batch = format!(
            "INSERT INTO batches (batch_id, owner_public_key, head_sequence, head_hash) VALUES ({}, {}, -1, '') ON CONFLICT DO NOTHING",
            state.database.kind.placeholder(1),
            state.database.kind.placeholder(2)
        );
        let result = sqlx::query(&insert_batch)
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
        let insert_owner = format!(
            "INSERT INTO batch_signers (batch_id, public_key) VALUES ({})",
            state.database.kind.placeholders(2)
        );
        sqlx::query(&insert_owner)
            .bind(&checkpoint.batch_id)
            .bind(&signer_key)
            .execute(&mut *tx)
            .await?;
        -1
    } else {
        if !batch_exists {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "batch does not exist; the first checkpoint must have sequence 0",
            ));
        }
        let suffix = if state.database.kind == DatabaseKind::Postgres {
            " FOR UPDATE"
        } else {
            ""
        };
        let head_query = format!(
            "SELECT head_sequence, head_hash FROM batches WHERE batch_id = {}{}",
            state.database.kind.placeholder(1),
            suffix
        );
        let row = sqlx::query(&head_query)
            .bind(&checkpoint.batch_id)
            .fetch_one(&mut *tx)
            .await?;
        let latest_sequence: i64 = row.try_get("head_sequence").map_err(ApiError::from)?;
        let latest_hash: String = row.try_get("head_hash").map_err(ApiError::from)?;
        let Some(next_sequence) = latest_sequence.checked_add(1) else {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "batch sequence is exhausted",
            ));
        };
        if checkpoint.sequence != next_sequence || checkpoint.previous_hash != latest_hash {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "checkpoint sequence or previous_hash does not match the ledger head",
            ));
        }
        latest_sequence
    };

    let insert_checkpoint = format!(
        "INSERT INTO checkpoints (batch_id, sequence, checkpoint, event_hash) VALUES ({})",
        state.database.kind.placeholders(4)
    );
    sqlx::query(&insert_checkpoint)
        .bind(&checkpoint.batch_id)
        .bind(checkpoint.sequence)
        .bind(encoded)
        .bind(&event_hash)
        .execute(&mut *tx)
        .await?;

    let update_head = format!(
        "UPDATE batches SET head_sequence = {}, head_hash = {} WHERE batch_id = {} AND head_sequence = {}",
        state.database.kind.placeholder(1),
        state.database.kind.placeholder(2),
        state.database.kind.placeholder(3),
        state.database.kind.placeholder(4)
    );
    let updated = sqlx::query(&update_head)
        .bind(checkpoint.sequence)
        .bind(&event_hash)
        .bind(&checkpoint.batch_id)
        .bind(expected_head_sequence)
        .execute(&mut *tx)
        .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "batch head changed concurrently; retry using the current head",
        ));
    }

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

pub fn attestation_signing_payload(
    attestation: &proto::BatchAttestation,
) -> proto::BatchAttestationSigningPayload {
    proto::BatchAttestationSigningPayload {
        batch_id: attestation.batch_id.clone(),
        claim_type: attestation.claim_type.clone(),
        claim_value: attestation.claim_value.clone(),
        evidence_sha256: attestation.evidence_sha256.clone(),
        evidence_uri: attestation.evidence_uri.clone(),
        issued_at_unix: attestation.issued_at_unix,
        expires_at_unix: attestation.expires_at_unix,
        issuer_public_key: attestation.issuer_public_key.clone(),
    }
}

pub fn sign_attestation(attestation: &mut proto::BatchAttestation, signing_key: &SigningKey) {
    attestation.issuer_public_key = signing_key.verifying_key().to_bytes().to_vec();
    attestation.signature = signing_key
        .sign(&attestation_signing_payload(attestation).encode_to_vec())
        .to_bytes()
        .to_vec();
}

fn validate_attestation(attestation: &proto::BatchAttestation) -> Result<(), ApiError> {
    validate_batch_id(&attestation.batch_id)?;
    let valid_claim_type = !attestation.claim_type.is_empty()
        && attestation.claim_type.len() <= 64
        && attestation
            .claim_type
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    let evidence_hash = hex::decode(&attestation.evidence_sha256)
        .map(|bytes| bytes.len() == 32 && hex::encode(bytes) == attestation.evidence_sha256)
        .unwrap_or(false);
    let evidence_uri_valid = attestation.evidence_uri.is_empty()
        || reqwest::Url::parse(&attestation.evidence_uri)
            .map(|url| url.scheme() == "https" && url.host().is_some())
            .unwrap_or(false);

    if !valid_claim_type
        || attestation.claim_value.trim().is_empty()
        || attestation.claim_value.len() > 512
        || !evidence_hash
        || attestation.evidence_uri.len() > 512
        || !evidence_uri_valid
        || attestation.issued_at_unix <= 0
        || attestation.expires_at_unix <= attestation.issued_at_unix
        || attestation.issuer_public_key.len() != 32
        || attestation.signature.len() != 64
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "attestation fields are invalid",
        ));
    }
    Ok(())
}

fn verify_attestation_signature(attestation: &proto::BatchAttestation) -> bool {
    let Ok(key_bytes) = <[u8; 32]>::try_from(attestation.issuer_public_key.as_slice()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&attestation.signature) else {
        return false;
    };
    key.verify(
        &attestation_signing_payload(attestation).encode_to_vec(),
        &signature,
    )
    .is_ok()
}

#[derive(Debug, Deserialize)]
pub struct AttestationQuery {
    pub after: Option<String>,
    pub limit: Option<u16>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AttestationPage {
    pub batch_id: String,
    pub attestations: Vec<VerifiedAttestation>,
    pub next_after_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifiedAttestation {
    pub attestation_id: String,
    pub claim_type: String,
    pub claim_value: String,
    pub issuer_label: String,
    pub issuer_public_key: String,
    pub evidence_sha256: String,
    pub evidence_uri: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub signature_valid: bool,
    pub issuer_active: bool,
    pub currently_valid: bool,
}

async fn append_attestation(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("application/x-protobuf")
    {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/x-protobuf",
        ));
    }

    let attestation = proto::BatchAttestation::decode(body)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid Protobuf attestation"))?;
    validate_attestation(&attestation)?;
    if !verify_attestation_signature(&attestation) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "attestation signature is invalid",
        ));
    }

    let issuer_key = hex::encode(&attestation.issuer_public_key);
    let encoded = attestation.encode_to_vec();
    let attestation_id = hex::encode(Sha256::digest(&encoded));
    let mut tx = state.database.pool.begin().await?;

    let active_query = format!(
        "SELECT 1 FROM trusted_attestors WHERE public_key = {} AND active = {}",
        state.database.kind.placeholder(1),
        state.database.kind.active_value()
    );
    if sqlx::query(&active_query)
        .bind(&issuer_key)
        .fetch_optional(&mut *tx)
        .await?
        .is_none()
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "attestation issuer is not enrolled or has been revoked",
        ));
    }

    let batch_query = format!(
        "SELECT 1 FROM batches WHERE batch_id = {}",
        state.database.kind.placeholder(1)
    );
    if sqlx::query(&batch_query)
        .bind(&attestation.batch_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_none()
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "batch not found"));
    }

    let existing_query = format!(
        "SELECT attestation FROM batch_attestations WHERE attestation_id = {}",
        state.database.kind.placeholder(1)
    );
    if let Some(row) = sqlx::query(&existing_query)
        .bind(&attestation_id)
        .fetch_optional(&mut *tx)
        .await?
    {
        let existing: Vec<u8> = row.try_get("attestation").map_err(ApiError::from)?;
        if existing == encoded {
            tx.commit().await?;
            return Ok(attestation_response(StatusCode::OK, attestation_id));
        }
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "attestation identifier collision",
        ));
    }

    let insert = format!(
        "INSERT INTO batch_attestations (attestation_id, batch_id, claim_type, claim_value, evidence_sha256, evidence_uri, issuer_public_key, issued_at_unix, expires_at_unix, attestation) VALUES ({})",
        state.database.kind.placeholders(10)
    );
    sqlx::query(&insert)
        .bind(&attestation_id)
        .bind(&attestation.batch_id)
        .bind(&attestation.claim_type)
        .bind(&attestation.claim_value)
        .bind(&attestation.evidence_sha256)
        .bind(&attestation.evidence_uri)
        .bind(&issuer_key)
        .bind(attestation.issued_at_unix)
        .bind(attestation.expires_at_unix)
        .bind(encoded)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok(attestation_response(StatusCode::CREATED, attestation_id))
}

fn attestation_response(status: StatusCode, attestation_id: String) -> Response {
    let response = proto::AppendAttestationResponse { attestation_id };
    (
        status,
        [(header::CONTENT_TYPE, "application/x-protobuf")],
        response.encode_to_vec(),
    )
        .into_response()
}

async fn list_attestations(
    State(state): State<AppState>,
    Path(batch_id): Path<String>,
    Query(query): Query<AttestationQuery>,
) -> Result<Json<AttestationPage>, ApiError> {
    validate_batch_id(&batch_id)?;
    let after = query.after.unwrap_or_default();
    let limit = query.limit.unwrap_or(100);
    if after.len() > 64
        || (!after.is_empty()
            && (after.len() != 64
                || after != after.to_ascii_lowercase()
                || after.bytes().any(|byte| !byte.is_ascii_hexdigit())))
        || !(1..=500).contains(&limit)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "after must be a SHA-256 id and limit must be between 1 and 500",
        ));
    }

    let batch_query = format!(
        "SELECT 1 FROM batches WHERE batch_id = {}",
        state.database.kind.placeholder(1)
    );
    if sqlx::query(&batch_query)
        .bind(&batch_id)
        .fetch_optional(&state.database.pool)
        .await?
        .is_none()
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "batch not found"));
    }

    let active = state.database.kind.active_value();
    let query = format!(
        "SELECT a.attestation_id, a.attestation, t.label AS issuer_label, CASE WHEN t.active = {active} THEN 1 ELSE 0 END AS issuer_active FROM batch_attestations a JOIN trusted_attestors t ON t.public_key = a.issuer_public_key WHERE a.batch_id = {} AND a.attestation_id > {} ORDER BY a.attestation_id LIMIT {}",
        state.database.kind.placeholder(1),
        state.database.kind.placeholder(2),
        state.database.kind.placeholder(3)
    );
    let rows = sqlx::query(&query)
        .bind(&batch_id)
        .bind(&after)
        .bind(i64::from(limit) + 1)
        .fetch_all(&state.database.pool)
        .await?;

    let has_more = rows.len() > limit as usize;
    let mut attestations = Vec::with_capacity(rows.len().min(limit as usize));
    for row in rows.into_iter().take(limit as usize) {
        let id: String = row.try_get("attestation_id").map_err(ApiError::from)?;
        let encoded: Vec<u8> = row.try_get("attestation").map_err(ApiError::from)?;
        let issuer_label: String = row.try_get("issuer_label").map_err(ApiError::from)?;
        let issuer_active: i64 = row.try_get("issuer_active").map_err(ApiError::from)?;
        let attestation = proto::BatchAttestation::decode(encoded.as_slice()).map_err(|error| {
            tracing::error!(%error, attestation_id = %id, "stored attestation could not be decoded");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored attestation could not be decoded",
            )
        })?;
        let signature_valid = validate_attestation(&attestation).is_ok()
            && verify_attestation_signature(&attestation)
            && hex::encode(Sha256::digest(&encoded)) == id;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| {
                tracing::error!(%error, "system clock is before Unix epoch");
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "system clock is invalid")
            })?
            .as_secs() as i64;
        let active = issuer_active != 0;
        let currently_valid = signature_valid
            && active
            && attestation.issued_at_unix <= now
            && attestation.expires_at_unix > now;
        attestations.push(VerifiedAttestation {
            attestation_id: id,
            claim_type: attestation.claim_type,
            claim_value: attestation.claim_value,
            issuer_label,
            issuer_public_key: hex::encode(attestation.issuer_public_key),
            evidence_sha256: attestation.evidence_sha256,
            evidence_uri: attestation.evidence_uri,
            issued_at_unix: attestation.issued_at_unix,
            expires_at_unix: attestation.expires_at_unix,
            signature_valid,
            issuer_active: active,
            currently_valid,
        });
    }
    let next_after_id = has_more
        .then(|| {
            attestations
                .last()
                .map(|attestation| attestation.attestation_id.clone())
        })
        .flatten();

    Ok(Json(AttestationPage {
        batch_id,
        attestations,
        next_after_id,
    }))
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

    let batch_head_query = format!(
        "SELECT head_sequence, head_hash FROM batches WHERE batch_id = {}",
        state.database.kind.placeholder(1)
    );
    let batch_head = sqlx::query(&batch_head_query)
        .bind(&batch_id)
        .fetch_optional(&state.database.pool)
        .await?;
    let Some(batch_head) = batch_head else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "batch not found"));
    };
    let stored_head_sequence: i64 = batch_head
        .try_get("head_sequence")
        .map_err(ApiError::from)?;
    let stored_head_hash: String = batch_head.try_get("head_hash").map_err(ApiError::from)?;

    let checkpoints_query = format!(
        "SELECT sequence, checkpoint, event_hash FROM checkpoints WHERE batch_id = {} ORDER BY sequence",
        state.database.kind.placeholder(1)
    );
    let mut rows = sqlx::query(&checkpoints_query)
        .bind(&batch_id)
        .fetch(&state.database.pool);

    let mut verified = true;
    let mut expected_sequence = 0_i64;
    let mut previous_hash = String::new();
    let mut head_sequence = -1_i64;
    let mut head_hash = String::new();
    let mut checkpoints = Vec::with_capacity(limit as usize);
    let mut next_after_sequence = None;

    while let Some(row) = rows.try_next().await? {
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

    verified &= head_sequence == stored_head_sequence
        && head_hash == stored_head_hash
        && stored_head_sequence >= 0;

    Ok(Json(BatchVerification {
        batch_id,
        verified,
        head_sequence: stored_head_sequence,
        head_hash: stored_head_hash,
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
        let database = connect_database("sqlite::memory:").await.unwrap();
        AppState {
            database,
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

    fn signed_attestation(signing_key: &SigningKey, claim_value: &str) -> proto::BatchAttestation {
        let issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut attestation = proto::BatchAttestation {
            batch_id: "honey-2026-001".to_owned(),
            claim_type: "organic-certification".to_owned(),
            claim_value: claim_value.to_owned(),
            evidence_sha256: "00".repeat(32),
            evidence_uri: String::new(),
            issued_at_unix,
            expires_at_unix: issued_at_unix + 3600,
            issuer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_attestation(&mut attestation, signing_key);
        attestation
    }

    async fn submit_attestation(
        state: &AppState,
        attestation: proto::BatchAttestation,
    ) -> Result<Response, ApiError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );
        append_attestation(
            State(state.clone()),
            headers,
            Bytes::from(attestation.encode_to_vec()),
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
    async fn attestation_signatures_retries_pagination_and_revocation_work() {
        let state = test_state().await;
        let producer = SigningKey::from_bytes(&[16; 32]);
        let issuer = SigningKey::from_bytes(&[17; 32]);
        register_test_signer(&state, &producer, "producer").await;
        assert_eq!(
            append(&state, signed_checkpoint(&producer, 0, String::new()))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );

        assert_eq!(
            register_attestor(
                State(state.clone()),
                admin_headers(),
                Json(SignerRegistration {
                    public_key: hex::encode(issuer.verifying_key().to_bytes()),
                    label: "organic certifier".to_owned(),
                }),
            )
            .await
            .unwrap()
            .status(),
            StatusCode::CREATED
        );

        let mut invalid = signed_attestation(&issuer, "verified");
        invalid.claim_value = "tampered".to_owned();
        assert_eq!(
            submit_attestation(&state, invalid)
                .await
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );

        let first = signed_attestation(&issuer, "verified");
        let second = signed_attestation(&issuer, "verified with audit");
        assert_eq!(
            submit_attestation(&state, first.clone())
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            submit_attestation(&state, first.clone())
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            submit_attestation(&state, second).await.unwrap().status(),
            StatusCode::CREATED
        );

        let Json(first_page) = list_attestations(
            State(state.clone()),
            Path("honey-2026-001".to_owned()),
            Query(AttestationQuery {
                after: None,
                limit: Some(1),
            }),
        )
        .await
        .unwrap();
        assert_eq!(first_page.attestations.len(), 1);
        assert!(first_page.attestations[0].signature_valid);
        assert!(first_page.attestations[0].issuer_active);
        assert!(first_page.attestations[0].currently_valid);
        let cursor = first_page.next_after_id.unwrap();

        let Json(second_page) = list_attestations(
            State(state.clone()),
            Path("honey-2026-001".to_owned()),
            Query(AttestationQuery {
                after: Some(cursor),
                limit: Some(1),
            }),
        )
        .await
        .unwrap();
        assert_eq!(second_page.attestations.len(), 1);
        assert!(second_page.next_after_id.is_none());

        let issuer_key = hex::encode(issuer.verifying_key().to_bytes());
        assert_eq!(
            revoke_attestor(
                State(state.clone()),
                admin_headers(),
                Path(issuer_key.clone()),
            )
            .await
            .unwrap(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            submit_attestation(&state, signed_attestation(&issuer, "new claim"))
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        let Json(revoked_page) = list_attestations(
            State(state),
            Path("honey-2026-001".to_owned()),
            Query(AttestationQuery {
                after: None,
                limit: Some(10),
            }),
        )
        .await
        .unwrap();
        assert!(revoked_page
            .attestations
            .iter()
            .all(|attestation| !attestation.issuer_active && !attestation.currently_valid));
    }

    #[tokio::test]
    async fn batch_head_tampering_is_detected_during_verification() {
        let state = test_state().await;
        let signer = SigningKey::from_bytes(&[18; 32]);
        register_test_signer(&state, &signer, "producer").await;
        assert_eq!(
            append(&state, signed_checkpoint(&signer, 0, String::new()))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );

        let manifest = proto::LedgerHeadManifest::decode(
            state
                .database
                .create_head_manifest()
                .await
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        assert_eq!(manifest.format_version, 1);
        assert!(manifest.generated_at_unix > 0);
        assert_eq!(manifest.heads.len(), 1);
        assert_eq!(manifest.heads[0].batch_id, "honey-2026-001");
        assert_eq!(manifest.heads[0].sequence, 0);

        sqlx::query("UPDATE batches SET head_hash = ? WHERE batch_id = ?")
            .bind("00".repeat(32))
            .bind("honey-2026-001")
            .execute(&state.database.pool)
            .await
            .unwrap();
        assert!(state.database.create_head_manifest().await.is_err());

        let Json(result) = verify_batch(
            State(state),
            Path("honey-2026-001".to_owned()),
            Query(VerifyQuery {
                after: None,
                limit: None,
            }),
        )
        .await
        .unwrap();
        assert!(!result.verified);
    }

    #[tokio::test]
    async fn head_manifest_contains_each_verified_batch_in_order() {
        let state = test_state().await;
        let honey_signer = SigningKey::from_bytes(&[26; 32]);
        let coffee_signer = SigningKey::from_bytes(&[27; 32]);
        register_test_signer(&state, &honey_signer, "honey producer").await;
        register_test_signer(&state, &coffee_signer, "coffee producer").await;
        assert_eq!(
            append(&state, signed_checkpoint(&honey_signer, 0, String::new()),)
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        let mut coffee_genesis = signed_checkpoint(&coffee_signer, 0, String::new());
        coffee_genesis.batch_id = "coffee-2026-002".to_owned();
        sign_checkpoint(&mut coffee_genesis, &coffee_signer);
        assert_eq!(
            append(&state, coffee_genesis).await.unwrap().status(),
            StatusCode::CREATED
        );

        let manifest = proto::LedgerHeadManifest::decode(
            state
                .database
                .create_head_manifest()
                .await
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        assert_eq!(manifest.heads.len(), 2);
        assert_eq!(manifest.heads[0].batch_id, "coffee-2026-002");
        assert_eq!(manifest.heads[1].batch_id, "honey-2026-001");
        assert!(manifest.heads.iter().all(|head| head.sequence == 0));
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
        let database = connect_database("sqlite::memory:").await.unwrap();
        let api = app(database, ADMIN_TOKEN);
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

    #[tokio::test]
    async fn sqlite_backup_restores_a_verifiable_ledger() {
        let directory = tempfile::tempdir().unwrap();
        let source_path = directory.path().join("source.db");
        let source_url = format!("sqlite://{}?mode=rwc", source_path.display());
        let database = connect_database(&source_url).await.unwrap();
        let state = AppState {
            database: database.clone(),
            admin_token: ADMIN_TOKEN.to_owned(),
        };
        let signer = SigningKey::from_bytes(&[15; 32]);
        register_test_signer(&state, &signer, "producer").await;
        let genesis = signed_checkpoint(&signer, 0, String::new());
        assert_eq!(
            append(&state, genesis).await.unwrap().status(),
            StatusCode::CREATED
        );
        let source_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM batches")
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(source_count, 1);

        let backup_path = directory.path().join("ledger-backup.db");
        database.backup_sqlite(&backup_path).await.unwrap();
        assert!(std::fs::metadata(&backup_path).unwrap().len() > 0);

        let quoted_path = directory.path().join("ledger's-backup.db");
        database.backup_sqlite(&quoted_path).await.unwrap();
        assert!(std::fs::metadata(&quoted_path).unwrap().len() > 0);

        let restored_url = format!("sqlite://{}?mode=rwc", backup_path.display());
        let restored = connect_database(&restored_url).await.unwrap();
        let restored_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM batches")
            .fetch_one(&restored.pool)
            .await
            .unwrap();
        assert_eq!(restored_count, 1);
        let Json(result) = verify_batch(
            State(AppState {
                database: restored,
                admin_token: ADMIN_TOKEN.to_owned(),
            }),
            Path("honey-2026-001".to_owned()),
            Query(VerifyQuery {
                after: None,
                limit: None,
            }),
        )
        .await
        .unwrap();
        assert!(result.verified);
        assert_eq!(result.checkpoints.len(), 1);
    }

    #[tokio::test]
    async fn sqlite_backup_rejects_an_in_memory_database() {
        let database = connect_database("sqlite::memory:").await.unwrap();
        let directory = tempfile::tempdir().unwrap();
        let backup_path = directory.path().join("ledger-backup.db");

        assert!(database.backup_sqlite(&backup_path).await.is_err());
        assert!(!backup_path.exists());
    }
}

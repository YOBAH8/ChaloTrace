use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use chalotrace::{app, connect_database, proto, sign_checkpoint, BatchVerification};
use ed25519_dalek::SigningKey;
use prost::Message;
use tower::ServiceExt;

const ADMIN_TOKEN: &str = "postgres-integration-test-admin-token";

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database; see docs/api.md"]
async fn postgres_migrations_concurrent_appends_and_verification() {
    let database_url = env::var("CHALOTRACE_TEST_POSTGRES_URL")
        .expect("set CHALOTRACE_TEST_POSTGRES_URL to a disposable PostgreSQL database URL");
    assert!(
        database_url.starts_with("postgres://") || database_url.starts_with("postgresql://"),
        "CHALOTRACE_TEST_POSTGRES_URL must use PostgreSQL"
    );

    let database = connect_database(&database_url)
        .await
        .expect("PostgreSQL migrations and connection should succeed");
    let api = app(database, ADMIN_TOKEN);
    let signing_key = SigningKey::generate(&mut rand_core::OsRng);
    let public_key = hex::encode(signing_key.verifying_key().to_bytes());
    let batch_id = format!(
        "pg-it-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after Unix epoch")
            .as_nanos()
    );

    let registration = api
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
                        "label": "postgres-integration"
                    })
                    .to_string(),
                ))
                .expect("valid registration request"),
        )
        .await
        .expect("signer registration request should complete");
    assert_eq!(registration.status(), StatusCode::CREATED);

    let genesis = checkpoint(&batch_id, 0, String::new(), "harvest", &signing_key);
    let genesis_response = submit_checkpoint(api.clone(), genesis).await;
    assert_eq!(genesis_response.status(), StatusCode::CREATED);
    let genesis_body = to_bytes(genesis_response.into_body(), 4096)
        .await
        .expect("genesis receipt body should be readable");
    let genesis_receipt = proto::AppendCheckpointResponse::decode(genesis_body)
        .expect("genesis receipt should be valid Protobuf");

    let first = checkpoint(
        &batch_id,
        1,
        genesis_receipt.event_hash.clone(),
        "handoff-a",
        &signing_key,
    );
    let second = checkpoint(
        &batch_id,
        1,
        genesis_receipt.event_hash,
        "handoff-b",
        &signing_key,
    );
    let first_request = tokio::spawn(submit_checkpoint(api.clone(), first));
    let second_request = tokio::spawn(submit_checkpoint(api.clone(), second));
    let first_status = first_request
        .await
        .expect("first concurrent request should complete")
        .status();
    let second_status = second_request
        .await
        .expect("second concurrent request should complete")
        .status();
    let statuses = [first_status, second_status];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::CREATED)
            .count(),
        1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::CONFLICT)
            .count(),
        1
    );

    let verification = api
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/verify/{batch_id}"))
                .body(Body::empty())
                .expect("valid verification request"),
        )
        .await
        .expect("verification request should complete");
    assert_eq!(verification.status(), StatusCode::OK);
    let body = to_bytes(verification.into_body(), 16 * 1024)
        .await
        .expect("verification response body should be readable");
    let result: BatchVerification =
        serde_json::from_slice(&body).expect("verification response should be valid JSON");
    assert!(result.verified);
    assert_eq!(result.head_sequence, 1);
    assert_eq!(result.checkpoints.len(), 2);
}

fn checkpoint(
    batch_id: &str,
    sequence: i64,
    previous_hash: String,
    event_type: &str,
    signing_key: &SigningKey,
) -> proto::Checkpoint {
    let mut checkpoint = proto::Checkpoint {
        batch_id: batch_id.to_owned(),
        sequence,
        event_type: event_type.to_owned(),
        location: "integration-test".to_owned(),
        occurred_at_unix: 1_798_000_000 + sequence,
        previous_hash,
        signer_public_key: Vec::new(),
        signature: Vec::new(),
    };
    sign_checkpoint(&mut checkpoint, signing_key);
    checkpoint
}

async fn submit_checkpoint(
    api: axum::Router,
    checkpoint: proto::Checkpoint,
) -> axum::response::Response {
    api.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/events")
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .body(Body::from(checkpoint.encode_to_vec()))
            .expect("valid checkpoint request"),
    )
    .await
    .expect("checkpoint request should complete")
}

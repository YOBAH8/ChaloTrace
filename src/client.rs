use std::{fmt, sync::Arc, time::Duration};

use ed25519_dalek::{Signer, SigningKey};
use prost::Message;
use reqwest::{header, StatusCode, Url};
use serde::Serialize;

use crate::{
    proto::{AppendAttestationResponse, AppendCheckpointResponse, BatchAttestation, Checkpoint},
    BatchVerification, VerifyQuery,
};

#[derive(Debug)]
pub enum ClientError {
    Http(reqwest::Error),
    Protobuf(prost::DecodeError),
    InvalidBaseUrl(String),
    InvalidInput(String),
    Signer(String),
    Api { status: StatusCode, body: String },
    Json(serde_json::Error),
}

fn validate_public_key(public_key: &str) -> Result<(), ClientError> {
    let bytes = hex::decode(public_key)
        .map_err(|_| ClientError::InvalidInput("public key must be hexadecimal".to_owned()))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ClientError::InvalidInput("public key must be 32 bytes".to_owned()))?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .map_err(|_| ClientError::InvalidInput("public key is not valid Ed25519".to_owned()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    #[test]
    fn prepared_checkpoint_is_signed_and_validated() {
        let signing_key = SigningKey::from_bytes(&[42; 32]);
        let client = ChaloTraceClient::new("https://ledger.example", signing_key.clone()).unwrap();
        let checkpoint = client
            .prepare_checkpoint(
                "honey-2026-001",
                0,
                String::new(),
                "harvest",
                "Central Province, Zambia",
                1_798_000_000,
            )
            .unwrap();

        assert_eq!(
            checkpoint.signer_public_key,
            signing_key.verifying_key().to_bytes()
        );
        assert!(signing_key
            .verifying_key()
            .verify(
                &crate::signing_payload(&checkpoint).encode_to_vec(),
                &ed25519_dalek::Signature::from_slice(&checkpoint.signature).unwrap()
            )
            .is_ok());
        assert!(client
            .prepare_checkpoint("bad/batch", 0, String::new(), "harvest", "here", 1)
            .is_err());
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(error) => write!(formatter, "HTTP request failed: {error}"),
            Self::Protobuf(error) => write!(formatter, "invalid Protobuf response: {error}"),
            Self::InvalidBaseUrl(error) => write!(formatter, "invalid base URL: {error}"),
            Self::InvalidInput(error) => write!(formatter, "invalid input: {error}"),
            Self::Signer(error) => write!(formatter, "signing operation failed: {error}"),
            Self::Api { status, body } => write!(formatter, "API returned {status}: {body}"),
            Self::Json(error) => write!(formatter, "invalid JSON response: {error}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<reqwest::Error> for ClientError {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error)
    }
}

impl From<prost::DecodeError> for ClientError {
    fn from(error: prost::DecodeError) -> Self {
        Self::Protobuf(error)
    }
}

pub trait CheckpointSigner: Send + Sync + 'static {
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], String>;
}

pub struct AttestationDetails<'a> {
    pub batch_id: &'a str,
    pub claim_type: &'a str,
    pub claim_value: &'a str,
    pub evidence_sha256: &'a str,
    pub evidence_uri: &'a str,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
}

impl CheckpointSigner for SigningKey {
    fn public_key(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], String> {
        Ok(Signer::sign(self, message).to_bytes())
    }
}

#[derive(Clone)]
pub struct ChaloTraceClient {
    http: reqwest::Client,
    base_url: Url,
    signer: Arc<dyn CheckpointSigner>,
}

impl ChaloTraceClient {
    pub fn new(base_url: &str, signing_key: SigningKey) -> Result<Self, ClientError> {
        Self::with_signer(base_url, Arc::new(signing_key))
    }

    pub fn with_signer(
        base_url: &str,
        signer: Arc<dyn CheckpointSigner>,
    ) -> Result<Self, ClientError> {
        let base_url =
            Url::parse(base_url).map_err(|error| ClientError::InvalidBaseUrl(error.to_string()))?;
        if !matches!(base_url.scheme(), "http" | "https") || base_url.host().is_none() {
            return Err(ClientError::InvalidBaseUrl(
                "expected an absolute HTTP or HTTPS URL".to_owned(),
            ));
        }
        let http = reqwest::Client::builder()
            .user_agent(concat!("chalotrace-rust/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            http,
            base_url,
            signer,
        })
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signer.public_key())
    }

    pub async fn verify_batch(&self, batch_id: &str) -> Result<BatchVerification, ClientError> {
        validate_batch_id(batch_id)?;
        let mut after = -1;
        let mut complete = None::<BatchVerification>;
        loop {
            let response = self
                .http
                .get(self.endpoint(&format!("/api/v1/verify/{batch_id}"))?)
                .query(&VerifyQuery {
                    after: Some(after),
                    limit: Some(500),
                })
                .send()
                .await?;
            let response = checked_response(response).await?;
            let mut page: BatchVerification = response.json().await?;
            if let Some(result) = &mut complete {
                result.verified &= page.verified;
                result.head_sequence = page.head_sequence;
                result.head_hash = page.head_hash;
                result.checkpoints.append(&mut page.checkpoints);
                result.next_after_sequence = page.next_after_sequence;
            } else {
                complete = Some(page);
            }
            match complete
                .as_ref()
                .and_then(|result| result.next_after_sequence)
            {
                Some(next) if next > after => after = next,
                Some(_) => {
                    return Err(ClientError::InvalidInput(
                        "server returned a non-advancing pagination cursor".to_owned(),
                    ));
                }
                None => {
                    return complete.ok_or_else(|| {
                        ClientError::InvalidInput("server returned no verification data".to_owned())
                    })
                }
            }
        }
    }

    pub async fn append_next(
        &self,
        batch_id: &str,
        event_type: &str,
        location: &str,
        occurred_at_unix: i64,
    ) -> Result<AppendCheckpointResponse, ClientError> {
        validate_batch_id(batch_id)?;
        if event_type.is_empty()
            || event_type.len() > 32
            || !event_type
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || location.is_empty()
            || location.len() > 128
            || occurred_at_unix <= 0
        {
            return Err(ClientError::InvalidInput(
                "event_type, location, or timestamp is invalid".to_owned(),
            ));
        }

        let (sequence, previous_hash) = match self.verify_batch(batch_id).await {
            Ok(batch) if batch.verified => (
                batch.head_sequence.checked_add(1).ok_or_else(|| {
                    ClientError::InvalidInput("batch sequence is exhausted".to_owned())
                })?,
                batch.head_hash,
            ),
            Ok(_) => {
                return Err(ClientError::InvalidInput(
                    "refusing to append to a batch with invalid history".to_owned(),
                ));
            }
            Err(ClientError::Api {
                status: StatusCode::NOT_FOUND,
                ..
            }) => (0, String::new()),
            Err(error) => return Err(error),
        };

        let checkpoint = self.prepare_checkpoint(
            batch_id,
            sequence,
            previous_hash,
            event_type,
            location,
            occurred_at_unix,
        )?;
        self.submit_checkpoint(&checkpoint).await
    }

    pub fn prepare_checkpoint(
        &self,
        batch_id: &str,
        sequence: i64,
        previous_hash: String,
        event_type: &str,
        location: &str,
        occurred_at_unix: i64,
    ) -> Result<Checkpoint, ClientError> {
        validate_batch_id(batch_id)?;
        if sequence < 0
            || event_type.is_empty()
            || event_type.len() > 32
            || !event_type
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || location.is_empty()
            || location.len() > 128
            || occurred_at_unix <= 0
            || (sequence == 0 && !previous_hash.is_empty())
            || (sequence > 0 && (previous_hash.len() != 64 || hex::decode(&previous_hash).is_err()))
        {
            return Err(ClientError::InvalidInput(
                "checkpoint fields are invalid".to_owned(),
            ));
        }
        let mut checkpoint = Checkpoint {
            batch_id: batch_id.to_owned(),
            sequence,
            event_type: event_type.to_owned(),
            location: location.to_owned(),
            occurred_at_unix,
            previous_hash,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        checkpoint.signer_public_key = self.signer.public_key().to_vec();
        let payload = crate::signing_payload(&checkpoint).encode_to_vec();
        checkpoint.signature = self
            .signer
            .sign(&payload)
            .map_err(ClientError::Signer)?
            .to_vec();
        Ok(checkpoint)
    }

    pub async fn submit_checkpoint(
        &self,
        checkpoint: &Checkpoint,
    ) -> Result<AppendCheckpointResponse, ClientError> {
        if checkpoint.signer_public_key.as_slice() != self.signer.public_key().as_slice() {
            return Err(ClientError::InvalidInput(
                "checkpoint was not signed by this client's key".to_owned(),
            ));
        }
        let response = self
            .http
            .post(self.endpoint("/api/v1/events")?)
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .body(checkpoint.encode_to_vec())
            .send()
            .await?;
        let response = checked_response(response).await?;
        Ok(AppendCheckpointResponse::decode(response.bytes().await?)?)
    }

    pub fn prepare_attestation(
        &self,
        details: AttestationDetails<'_>,
    ) -> Result<BatchAttestation, ClientError> {
        validate_batch_id(details.batch_id)?;
        let valid_claim_type = !details.claim_type.is_empty()
            && details.claim_type.len() <= 64
            && details
                .claim_type
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        let evidence_hash = hex::decode(details.evidence_sha256)
            .map(|bytes| bytes.len() == 32 && hex::encode(bytes) == details.evidence_sha256)
            .unwrap_or(false);
        let valid_evidence_uri = details.evidence_uri.is_empty()
            || Url::parse(details.evidence_uri)
                .map(|url| url.scheme() == "https" && url.host().is_some())
                .unwrap_or(false);
        if !valid_claim_type
            || details.claim_value.trim().is_empty()
            || details.claim_value.len() > 512
            || !evidence_hash
            || details.evidence_uri.len() > 512
            || !valid_evidence_uri
            || details.issued_at_unix <= 0
            || details.expires_at_unix <= details.issued_at_unix
        {
            return Err(ClientError::InvalidInput(
                "attestation fields are invalid".to_owned(),
            ));
        }

        let mut attestation = BatchAttestation {
            batch_id: details.batch_id.to_owned(),
            claim_type: details.claim_type.to_owned(),
            claim_value: details.claim_value.to_owned(),
            evidence_sha256: details.evidence_sha256.to_owned(),
            evidence_uri: details.evidence_uri.to_owned(),
            issued_at_unix: details.issued_at_unix,
            expires_at_unix: details.expires_at_unix,
            issuer_public_key: self.signer.public_key().to_vec(),
            signature: Vec::new(),
        };
        let payload = crate::attestation_signing_payload(&attestation).encode_to_vec();
        attestation.signature = self
            .signer
            .sign(&payload)
            .map_err(ClientError::Signer)?
            .to_vec();
        Ok(attestation)
    }

    pub async fn submit_attestation(
        &self,
        attestation: &BatchAttestation,
    ) -> Result<AppendAttestationResponse, ClientError> {
        if attestation.issuer_public_key.as_slice() != self.signer.public_key().as_slice() {
            return Err(ClientError::InvalidInput(
                "attestation was not signed by this client's key".to_owned(),
            ));
        }
        let response = self
            .http
            .post(self.endpoint("/api/v1/attestations")?)
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .body(attestation.encode_to_vec())
            .send()
            .await?;
        let response = checked_response(response).await?;
        Ok(AppendAttestationResponse::decode(response.bytes().await?)?)
    }

    fn endpoint(&self, path: &str) -> Result<Url, ClientError> {
        self.base_url
            .join(path)
            .map_err(|error| ClientError::InvalidBaseUrl(error.to_string()))
    }
}

#[derive(Clone)]
pub struct AdminClient {
    http: reqwest::Client,
    base_url: Url,
    token: String,
}

impl AdminClient {
    pub fn new(base_url: &str, token: impl Into<String>) -> Result<Self, ClientError> {
        let base_url =
            Url::parse(base_url).map_err(|error| ClientError::InvalidBaseUrl(error.to_string()))?;
        if !matches!(base_url.scheme(), "http" | "https") || base_url.host().is_none() {
            return Err(ClientError::InvalidBaseUrl(
                "expected an absolute HTTP or HTTPS URL".to_owned(),
            ));
        }
        Ok(Self {
            http: reqwest::Client::builder()
                .user_agent(concat!("chalotrace-rust/", env!("CARGO_PKG_VERSION")))
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(15))
                .build()?,
            base_url,
            token: token.into(),
        })
    }

    pub async fn register_signer(&self, public_key: &str, label: &str) -> Result<(), ClientError> {
        validate_public_key(public_key)?;
        #[derive(Serialize)]
        struct Request<'a> {
            public_key: &'a str,
            label: &'a str,
        }
        let response = self
            .http
            .post(self.endpoint("/api/v1/admin/signers")?)
            .bearer_auth(&self.token)
            .json(&Request { public_key, label })
            .send()
            .await?;
        checked_response(response).await?;
        Ok(())
    }

    pub async fn register_attestor(
        &self,
        public_key: &str,
        label: &str,
    ) -> Result<(), ClientError> {
        validate_public_key(public_key)?;
        #[derive(Serialize)]
        struct Request<'a> {
            public_key: &'a str,
            label: &'a str,
        }
        let response = self
            .http
            .post(self.endpoint("/api/v1/admin/attestors")?)
            .bearer_auth(&self.token)
            .json(&Request { public_key, label })
            .send()
            .await?;
        checked_response(response).await?;
        Ok(())
    }

    pub async fn grant_batch_signer(
        &self,
        batch_id: &str,
        public_key: &str,
    ) -> Result<(), ClientError> {
        validate_public_key(public_key)?;
        validate_batch_id(batch_id)?;
        #[derive(Serialize)]
        struct Request<'a> {
            public_key: &'a str,
        }
        let response = self
            .http
            .post(self.endpoint(&format!("/api/v1/admin/batches/{batch_id}/signers"))?)
            .bearer_auth(&self.token)
            .json(&Request { public_key })
            .send()
            .await?;
        checked_response(response).await?;
        Ok(())
    }

    pub async fn revoke_signer(&self, public_key: &str) -> Result<(), ClientError> {
        validate_public_key(public_key)?;
        let response = self
            .http
            .delete(self.endpoint(&format!("/api/v1/admin/signers/{public_key}"))?)
            .bearer_auth(&self.token)
            .send()
            .await?;
        checked_response(response).await?;
        Ok(())
    }

    pub async fn revoke_attestor(&self, public_key: &str) -> Result<(), ClientError> {
        validate_public_key(public_key)?;
        let response = self
            .http
            .delete(self.endpoint(&format!("/api/v1/admin/attestors/{public_key}"))?)
            .bearer_auth(&self.token)
            .send()
            .await?;
        checked_response(response).await?;
        Ok(())
    }

    fn endpoint(&self, path: &str) -> Result<Url, ClientError> {
        self.base_url
            .join(path)
            .map_err(|error| ClientError::InvalidBaseUrl(error.to_string()))
    }
}

async fn checked_response(response: reqwest::Response) -> Result<reqwest::Response, ClientError> {
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status();
    let body = response.text().await?;
    Err(ClientError::Api { status, body })
}

fn validate_batch_id(batch_id: &str) -> Result<(), ClientError> {
    if !batch_id.is_empty()
        && batch_id.len() <= 128
        && batch_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(())
    } else {
        Err(ClientError::InvalidInput(
            "batch_id must be 1-128 ASCII letters, digits, '-' or '_'".to_owned(),
        ))
    }
}

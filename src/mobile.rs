use std::{fmt, sync::Arc};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use prost::Message;

use crate::{
    client::{AttestationDetails, ChaloTraceClient, CheckpointSigner, ClientError},
    proto::BatchAttestation,
};

#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum NativeSignerError {
    OperationFailed(String),
}

impl fmt::Display for NativeSignerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationFailed(message) => formatter.write_str(message),
        }
    }
}

#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum MobileError {
    InvalidInput(String),
    Signer(String),
}

impl fmt::Display for MobileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(message) | Self::Signer(message) => formatter.write_str(message),
        }
    }
}

#[uniffi::export(rust, foreign)]
pub trait NativePrivateKey: Send + Sync + fmt::Debug {
    fn public_key(&self) -> Result<Vec<u8>, NativeSignerError>;
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, NativeSignerError>;
}

struct NativeSignerAdapter {
    native: Arc<dyn NativePrivateKey>,
    public_key: [u8; 32],
    verifying_key: VerifyingKey,
}

impl CheckpointSigner for NativeSignerAdapter {
    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], String> {
        let signature = self
            .native
            .sign(message.to_vec())
            .map_err(|error| error.to_string())?;
        let signature: [u8; 64] = signature
            .try_into()
            .map_err(|_| "native signer returned a signature with an invalid length".to_owned())?;
        self.verifying_key
            .verify(message, &Signature::from_bytes(&signature))
            .map_err(|_| "native signer returned an invalid signature".to_owned())?;
        Ok(signature)
    }
}

#[derive(uniffi::Record)]
pub struct MobileAttestationDetails {
    pub batch_id: String,
    pub claim_type: String,
    pub claim_value: String,
    pub evidence_sha256: String,
    pub evidence_uri: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
}

#[derive(uniffi::Object)]
pub struct MobileClient {
    client: ChaloTraceClient,
}

#[uniffi::export]
impl MobileClient {
    #[uniffi::constructor]
    pub fn new(
        base_url: String,
        native_signer: Arc<dyn NativePrivateKey>,
    ) -> Result<Arc<Self>, MobileError> {
        let key = native_signer
            .public_key()
            .map_err(|error| MobileError::Signer(error.to_string()))?;
        let public_key: [u8; 32] = key.try_into().map_err(|_| {
            MobileError::Signer("native signer returned a public key with an invalid length".into())
        })?;
        let verifying_key = VerifyingKey::from_bytes(&public_key)
            .map_err(|error| MobileError::Signer(error.to_string()))?;
        let signer = Arc::new(NativeSignerAdapter {
            native: native_signer,
            public_key,
            verifying_key,
        });
        let client = ChaloTraceClient::with_signer(&base_url, signer).map_err(map_client_error)?;
        Ok(Arc::new(Self { client }))
    }

    pub fn public_key_hex(&self) -> String {
        self.client.public_key_hex()
    }

    pub fn prepare_checkpoint(
        &self,
        batch_id: String,
        sequence: i64,
        previous_hash: String,
        event_type: String,
        location: String,
        occurred_at_unix: i64,
    ) -> Result<Vec<u8>, MobileError> {
        self.client
            .prepare_checkpoint(
                &batch_id,
                sequence,
                previous_hash,
                &event_type,
                &location,
                occurred_at_unix,
            )
            .map(|checkpoint| checkpoint.encode_to_vec())
            .map_err(map_client_error)
    }

    pub fn prepare_attestation(
        &self,
        details: MobileAttestationDetails,
    ) -> Result<Vec<u8>, MobileError> {
        self.client
            .prepare_attestation(AttestationDetails {
                batch_id: &details.batch_id,
                claim_type: &details.claim_type,
                claim_value: &details.claim_value,
                evidence_sha256: &details.evidence_sha256,
                evidence_uri: &details.evidence_uri,
                issued_at_unix: details.issued_at_unix,
                expires_at_unix: details.expires_at_unix,
            })
            .map(|attestation: BatchAttestation| attestation.encode_to_vec())
            .map_err(map_client_error)
    }
}

fn map_client_error(error: ClientError) -> MobileError {
    match error {
        ClientError::Signer(message) => MobileError::Signer(message),
        error => MobileError::InvalidInput(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;
    use crate::proto::Checkpoint;

    #[derive(Debug)]
    struct TestNativeSigner(SigningKey);

    impl NativePrivateKey for TestNativeSigner {
        fn public_key(&self) -> Result<Vec<u8>, NativeSignerError> {
            Ok(self.0.verifying_key().to_bytes().to_vec())
        }

        fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, NativeSignerError> {
            Ok(Signer::sign(&self.0, &message).to_bytes().to_vec())
        }
    }

    #[test]
    fn mobile_signer_produces_valid_protobuf_without_exporting_private_key() {
        let key = SigningKey::from_bytes(&[24; 32]);
        let client = MobileClient::new(
            "https://ledger.example".to_owned(),
            Arc::new(TestNativeSigner(key.clone())),
        )
        .unwrap();
        let encoded = client
            .prepare_checkpoint(
                "mobile-batch-1".to_owned(),
                0,
                String::new(),
                "harvest".to_owned(),
                "cooperative".to_owned(),
                1_798_000_000,
            )
            .unwrap();
        let checkpoint = Checkpoint::decode(encoded.as_slice()).unwrap();

        assert_eq!(checkpoint.signer_public_key, key.verifying_key().to_bytes());
        assert!(key
            .verifying_key()
            .verify(
                &crate::signing_payload(&checkpoint).encode_to_vec(),
                &Signature::from_slice(&checkpoint.signature).unwrap()
            )
            .is_ok());
    }

    #[derive(Debug)]
    struct InvalidNativeSigner(SigningKey);

    impl NativePrivateKey for InvalidNativeSigner {
        fn public_key(&self) -> Result<Vec<u8>, NativeSignerError> {
            Ok(self.0.verifying_key().to_bytes().to_vec())
        }

        fn sign(&self, _message: Vec<u8>) -> Result<Vec<u8>, NativeSignerError> {
            Ok(vec![0; 64])
        }
    }

    #[test]
    fn mobile_signer_rejects_invalid_native_signature() {
        let client = MobileClient::new(
            "https://ledger.example".to_owned(),
            Arc::new(InvalidNativeSigner(SigningKey::from_bytes(&[25; 32]))),
        )
        .unwrap();

        assert!(matches!(
            client.prepare_checkpoint(
                "mobile-batch-1".to_owned(),
                0,
                String::new(),
                "harvest".to_owned(),
                "cooperative".to_owned(),
                1_798_000_000,
            ),
            Err(MobileError::Signer(_))
        ));
    }
}

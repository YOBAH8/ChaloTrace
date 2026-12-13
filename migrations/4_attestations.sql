CREATE TABLE trusted_attestors (
    public_key TEXT PRIMARY KEY NOT NULL,
    label TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE batch_attestations (
    attestation_id TEXT PRIMARY KEY NOT NULL,
    batch_id TEXT NOT NULL REFERENCES batches(batch_id),
    claim_type TEXT NOT NULL,
    claim_value TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    evidence_uri TEXT NOT NULL,
    issuer_public_key TEXT NOT NULL REFERENCES trusted_attestors(public_key),
    issued_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL,
    attestation BLOB NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX batch_attestations_batch_id
    ON batch_attestations (batch_id, attestation_id);

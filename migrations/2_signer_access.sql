CREATE TABLE trusted_signers (
    public_key TEXT PRIMARY KEY NOT NULL,
    label TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE batches (
    batch_id TEXT PRIMARY KEY NOT NULL,
    owner_public_key TEXT NOT NULL REFERENCES trusted_signers(public_key),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE batch_signers (
    batch_id TEXT NOT NULL REFERENCES batches(batch_id),
    public_key TEXT NOT NULL REFERENCES trusted_signers(public_key),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (batch_id, public_key)
);

CREATE INDEX batch_signers_public_key
    ON batch_signers (public_key);

CREATE TABLE checkpoints (
    batch_id TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    checkpoint BYTEA NOT NULL,
    event_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (batch_id, sequence)
);

CREATE INDEX checkpoints_batch_sequence
    ON checkpoints (batch_id, sequence);

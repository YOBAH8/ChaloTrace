CREATE TABLE IF NOT EXISTS checkpoints (
    batch_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    checkpoint BLOB NOT NULL,
    event_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (batch_id, sequence)
);

CREATE INDEX IF NOT EXISTS checkpoints_batch_sequence
    ON checkpoints (batch_id, sequence);

ALTER TABLE batches ADD COLUMN head_sequence INTEGER NOT NULL DEFAULT -1;
ALTER TABLE batches ADD COLUMN head_hash TEXT NOT NULL DEFAULT '';

UPDATE batches
SET head_sequence = COALESCE(
        (SELECT MAX(sequence) FROM checkpoints WHERE checkpoints.batch_id = batches.batch_id),
        -1
    ),
    head_hash = COALESCE(
        (SELECT event_hash FROM checkpoints
         WHERE checkpoints.batch_id = batches.batch_id
         ORDER BY sequence DESC LIMIT 1),
        ''
    );

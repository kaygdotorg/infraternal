-- Revoke the generation and record encrypted-file cleanup in the same write
-- (D168, #643). A crash before unlink cannot restore the old generation.
CREATE TABLE ca_copy_retirements (
    user_id TEXT NOT NULL REFERENCES users(id),
    generation INTEGER NOT NULL CHECK(generation > 0),
    PRIMARY KEY(user_id, generation)
) STRICT;

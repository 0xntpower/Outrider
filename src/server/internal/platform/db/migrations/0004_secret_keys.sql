-- The keys the server makes for itself. A value is a secret: it is never
-- logged and never in an answer (see package db's doc comment).

CREATE TABLE secret_keys (
    name       TEXT    PRIMARY KEY,
    value      BLOB    NOT NULL CHECK (length(value) = 32),
    created_at INTEGER NOT NULL
) STRICT;

-- The confirmations an MCP call has used, each kept at least until it
-- expires, so a confirmation counts once, a restart included, whatever its
-- call changes after. mac is the confirmation's MAC as it was sent, which
-- names it, and expires_at its expiry, after which the confirmation is
-- refused anyway.

CREATE TABLE spent_confirmations (
    mac        TEXT    PRIMARY KEY,
    expires_at INTEGER NOT NULL
) STRICT;

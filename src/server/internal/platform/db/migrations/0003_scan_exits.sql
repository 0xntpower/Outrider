-- The Tor exits a Tor scan's circuits used, each once per scan, as the server
-- read them through Tor's control socket while the scan ran. first_seen is
-- when the server first read the exit. An exit Tor had no router status for,
-- one that left the consensus, has an empty address until a later read finds
-- one. The scan page shows them, and the export never does.

CREATE TABLE scan_exits (
    scan_id     INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    fingerprint TEXT    NOT NULL,
    nickname    TEXT    NOT NULL DEFAULT '',
    address     TEXT    NOT NULL DEFAULT '',
    first_seen  INTEGER NOT NULL,
    PRIMARY KEY (scan_id, fingerprint)
) STRICT;

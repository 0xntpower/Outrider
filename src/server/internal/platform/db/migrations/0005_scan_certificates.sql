-- The certificates a scan saw: for each host and port of the scan's start
-- URLs, the SHA-256 fingerprint of each certificate the site served there, as
-- a scanner reported them on the final status of a run that completed. The
-- scan page and the export flag a scan whose fingerprints on a host and port
-- differ from those of the latest earlier scan of its site that recorded one
-- there, of either route.

CREATE TABLE scan_certificates (
    scan_id INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    host    TEXT    NOT NULL,
    port    INTEGER NOT NULL,
    sha256  TEXT    NOT NULL,
    PRIMARY KEY (scan_id, host, port, sha256)
) STRICT;

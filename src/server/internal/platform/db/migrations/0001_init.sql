-- The first schema. The doc comment of package db states the conventions
-- every table follows.

CREATE TABLE sites (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Unique whatever its case. NOCASE folds ASCII letters only, so "Shop"
    -- and "SHOP" collide while "Café" and "CAFÉ" do not.
    name       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE site_urls (
    site_id  INTEGER NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK (position >= 0),
    url      TEXT    NOT NULL,
    PRIMARY KEY (site_id, position),
    UNIQUE (site_id, url)
) STRICT;

CREATE TABLE scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id     INTEGER NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    level       TEXT    NOT NULL CHECK (level IN ('safe', 'attack')),
    has_session INTEGER NOT NULL CHECK (has_session IN (0, 1)),
    urls        TEXT    NOT NULL,
    hosts       TEXT    NOT NULL,
    status      TEXT    NOT NULL
                CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    error       TEXT    NOT NULL DEFAULT '',
    queued_at   INTEGER NOT NULL,
    started_at  INTEGER,
    finished_at INTEGER
) STRICT;

-- A site's scans, for its scan list and for the cascade when it is deleted.
CREATE INDEX scans_site_id ON scans (site_id);

CREATE TABLE scanner_runs (
    scan_id     INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    scanner     TEXT    NOT NULL,
    state       TEXT    NOT NULL CHECK (state IN
                ('pending', 'running', 'completed', 'failed', 'cancelled', 'timed_out')),
    phase       TEXT    NOT NULL DEFAULT '',
    version     TEXT    NOT NULL DEFAULT '',
    error       TEXT    NOT NULL DEFAULT '',
    started_at  INTEGER,
    finished_at INTEGER,
    PRIMARY KEY (scan_id, scanner)
) STRICT;

CREATE TABLE findings (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id        INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    fingerprint    TEXT    NOT NULL,
    scanner        TEXT    NOT NULL,
    rule_id        TEXT    NOT NULL,
    host           TEXT    NOT NULL,
    title          TEXT    NOT NULL,
    severity       TEXT    NOT NULL
                   CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    confidence     TEXT    NOT NULL DEFAULT '',
    cwe            INTEGER NOT NULL DEFAULT 0 CHECK (cwe >= 0),
    description    TEXT    NOT NULL DEFAULT '',
    solution       TEXT    NOT NULL DEFAULT '',
    -- Finding.References, renamed because REFERENCES is an SQL keyword.
    refs           TEXT    NOT NULL,
    locations      TEXT    NOT NULL,
    location_count INTEGER NOT NULL CHECK (location_count >= 0),
    partial        INTEGER NOT NULL CHECK (partial IN (0, 1)),
    UNIQUE (scan_id, fingerprint)
) STRICT;

CREATE TABLE dismissals (
    site_id     INTEGER NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    fingerprint TEXT    NOT NULL,
    reason      TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (site_id, fingerprint)
) STRICT;

CREATE TABLE refusals (
    scan_id INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    host    TEXT    NOT NULL,
    port    INTEGER NOT NULL,
    reason  TEXT    NOT NULL,
    PRIMARY KEY (scan_id, host, port, reason)
) STRICT;

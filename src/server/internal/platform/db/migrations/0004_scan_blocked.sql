-- Why a scan reads as blocked, empty when nothing says it was: the probes of
-- a Tor scan's start URLs, at its start and its end, and on either route a
-- scanner most of whose answers were challenges or walls. The scan worker
-- writes it while the scan runs, and the scan keeps it once it ended. A scan
-- stored before this column existed reads as not blocked, which the default
-- gives it.

ALTER TABLE scans ADD COLUMN blocked TEXT NOT NULL DEFAULT '';

-- Whether a scan's start probe put every start URL's redirect on record: set
-- for a scan without a session whose every start URL answered the probe. Only
-- then does the scan's view list a refusal of another host of the site's own
-- domain as a hint rather than a cut. A scan stored before this column existed,
-- whose redirects within the site were never recorded, reads as not checked,
-- which the default gives it, so it keeps the coverage warning it had.

ALTER TABLE scans ADD COLUMN redirects_checked INTEGER NOT NULL DEFAULT 0;

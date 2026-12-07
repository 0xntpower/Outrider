-- A scan's route, the way its requests leave for the site: direct, from the
-- host's own address through outrider-egress, or tor, through
-- outrider-egress-tor and the Tor network. A scan stored before routes existed
-- went direct, which the default gives it.

ALTER TABLE scans ADD COLUMN route TEXT NOT NULL DEFAULT 'direct' CHECK (route IN ('direct', 'tor'));

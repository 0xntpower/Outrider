// Firefox's locked preferences for ZAP's browsers that the Preferences
// policy in policies.json may not set, since it refuses every privacy.
// preference but a few. The ZAP image copies this file into /etc/firefox-esr,
// which Debian's Firefox reads as default preferences, where locked holds
// each against any value a profile sets.
pref("privacy.resistFingerprinting", true, locked);
pref("privacy.spoof_english", 2, locked);

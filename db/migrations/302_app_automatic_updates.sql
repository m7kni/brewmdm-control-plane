-- brewmdm-migration: 302
-- from-digest: 867130b1a5967c3e70b370bdcc9aa118d3b953a5e43dadb48c971f13dd13d258
-- to-digest: d149e4ba168474615094e91536dbb36e65b137080e31fc4a638ac709261e2c05
-- Whether a device keeps an assigned Apps and Books app up to date by itself:
-- always, never, or by the device's own App Store settings. New and existing
-- assignments are always on. As with the removal options, a change retires the
-- row and inserts another, so the history keeps each choice.
ALTER TABLE mdm_apps_books_group_assignments
    ADD COLUMN automatic_updates text NOT NULL DEFAULT 'always-on' CHECK (automatic_updates IN ('always-on', 'always-off', 'store-settings'));
ALTER TABLE mdm_apps_books_enrolment_assignments
    ADD COLUMN automatic_updates text NOT NULL DEFAULT 'always-on' CHECK (automatic_updates IN ('always-on', 'always-off', 'store-settings'));

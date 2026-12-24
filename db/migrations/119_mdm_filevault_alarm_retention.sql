-- brewmdm-migration: 119
-- from-digest: bbeaa67b8ef53cfc09b220299e741a46b01e37f7a0f8ff96d159e2289f827a49
-- to-digest: 927af747b8dc08abac833c3b169364bfb632ebee3ebfc871a5a25356af5b5358

-- Obsolete rotation alarm claims may be pruned under FileVault custody.
-- No UPDATE authority or deletion of audit, escrow, or device records.
GRANT DELETE ON mdm_filevault_rotation_alarms TO brewmdm_app;

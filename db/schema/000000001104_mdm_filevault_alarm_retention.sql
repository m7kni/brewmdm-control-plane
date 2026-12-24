-- Obsolete rotation alarm claims may be pruned under FileVault custody.
-- No UPDATE authority or deletion of audit, escrow, or device records.
GRANT DELETE ON mdm_filevault_rotation_alarms TO brewmdm_app;

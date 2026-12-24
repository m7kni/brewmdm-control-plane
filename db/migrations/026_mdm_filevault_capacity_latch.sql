-- brewmdm-migration: 026
-- from-digest: 7603025db709afc5034616c41c30a713f0f4e5bb449e7d88b78df328cfd09abb
-- to-digest: 4213ac1e084ec15da8fbfb04bd205e4d570b015b18269840fa8a5be16aec88ce
-- Keep capacity history independent of the latest content-rejection reason.
ALTER TABLE mdm_filevault_status
    ADD COLUMN last_capacity_rejection_at timestamptz;
GRANT UPDATE (last_capacity_rejection_at) ON mdm_filevault_status TO brewmdm_app;
ALTER TABLE mdm_filevault_prk_escrow
    ADD COLUMN confirmed_cms_digests bytea[] NOT NULL DEFAULT '{}';
CREATE INDEX mdm_filevault_confirmed_cms_idx
    ON mdm_filevault_prk_escrow USING gin (confirmed_cms_digests);
GRANT UPDATE (confirmed_cms_digests) ON mdm_filevault_prk_escrow TO brewmdm_app;

CREATE FUNCTION brewmdm_filevault_legacy_marker(payload bytea, request_type text)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT position(convert_to('FDE_PersonalRecoveryKeyCMS','UTF8') IN payload)>0
        OR position(convert_to('EncryptedNewRecoveryKey','UTF8') IN payload)>0
        OR (position(convert_to('FileVaultUnlock','UTF8') IN payload)>0
            AND NOT (request_type='RotateFileVaultKey'
                AND public.brewmdm_bytea_occurrences(payload,convert_to('FileVaultUnlock','UTF8'))=1
                AND position(convert_to('<key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict>','UTF8') IN payload)>0))
$$;
CREATE INDEX mdm_command_results_filevault_legacy_idx ON mdm_command_results (queue_id)
    WHERE brewmdm_filevault_legacy_marker(raw_payload, ''::text);
CREATE INDEX mdm_command_result_history_filevault_legacy_idx ON mdm_command_result_history (id)
    WHERE brewmdm_filevault_legacy_marker(raw_payload, ''::text);
CREATE INDEX mdm_commands_filevault_legacy_idx ON mdm_commands (id)
    WHERE brewmdm_filevault_legacy_marker(raw_payload, request_type::text);

-- The latest content rejection can change independently of a prior capacity
-- rejection. Keep the capacity time on the status row because audit events
-- follow the general retention policy.
ALTER TABLE mdm_filevault_status
    ADD COLUMN last_capacity_rejection_at timestamptz;
GRANT UPDATE (last_capacity_rejection_at) ON mdm_filevault_status TO brewmdm_app;

-- Keep every accepted confirmation envelope's digest with its escrow row.
-- Shredding that row retires its replay history under the existing F3 bound.
ALTER TABLE mdm_filevault_prk_escrow
    ADD COLUMN confirmed_cms_digests bytea[] NOT NULL DEFAULT '{}';
CREATE INDEX mdm_filevault_confirmed_cms_idx
    ON mdm_filevault_prk_escrow USING gin (confirmed_cms_digests);
GRANT UPDATE (confirmed_cms_digests) ON mdm_filevault_prk_escrow TO brewmdm_app;

-- Keep the startup check proportional to contaminated rows rather than the
-- lifetime command history. Index predicates are reevaluated on every write,
-- including later imports and updates after a clean startup.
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

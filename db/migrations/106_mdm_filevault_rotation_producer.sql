-- brewmdm-migration: 106
-- from-digest: a5ab0c5eb9e8e458cde338bbad246b6f3da85c532d257db781a31b0879a130bb
-- to-digest: a8b6bad82d9928e35c6ccf776954ba750afe9f865e4f7a7aea0818725c04a4ef

-- On-demand Owner FileVault personal recovery key rotation (FileVault escrow
-- contract r2.1 packet P7, BMC-0441). RotateFileVaultKey presents the current
-- personal recovery key as FileVaultUnlock.Password, so, like the closed sealed
-- commands (fragment 1044) and Recovery Lock (fragment 1083), its durable
-- command body is only the exact placeholder: the connect queue builds the
-- body at delivery from FileVault custody and never stores it. Fragment 916's
-- predicate is kept verbatim for every other body, so its redacted-marker and
-- no-private-export rules still bind any body that mentions FileVaultUnlock.
-- Equality, not XML/key searching, admits the placeholder.
ALTER TABLE mdm_commands DROP CONSTRAINT mdm_commands_filevault_sealed_body_check;
ALTER TABLE mdm_commands ADD CONSTRAINT mdm_commands_filevault_sealed_body_check CHECK (
    (
        request_type = 'RotateFileVaultKey'
        AND raw_payload = convert_to('BREWMDM-SEALED:RotateFileVaultKey', 'UTF8')
    ) OR (
        position(convert_to('<key>FileVaultUnlock</key>', 'UTF8') IN raw_payload) = 0
        AND request_type <> 'RotateFileVaultKey'
    ) OR (
        brewmdm_bytea_occurrences(raw_payload, convert_to('<key>FileVaultUnlock</key>', 'UTF8')) = 1
        AND brewmdm_bytea_occurrences(raw_payload, convert_to('<key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict>', 'UTF8')) = 1
        AND brewmdm_bytea_occurrences(raw_payload, convert_to('<dict><key>Password</key><string>BREWMDM-SEALED</string></dict>', 'UTF8')) = 1
        AND brewmdm_bytea_occurrences(raw_payload, convert_to('<key>Password</key>', 'UTF8')) = 1
        AND position(convert_to('PrivateKeyExport', 'UTF8') IN raw_payload) = 0
        AND (request_type <> 'RotateFileVaultKey' OR substring(raw_payload FROM 1 FOR 5) = convert_to('<?xml', 'UTF8'))
    )
) NOT VALID;

-- Who asked for a rotation: an Owner (requested_by is that user) or, for a
-- later scheduled rotation, the server itself, audited as the server actor
-- with no login identity behind it. Every existing row is an Owner request.
ALTER TABLE mdm_filevault_rotations ALTER COLUMN requested_by DROP NOT NULL;
ALTER TABLE mdm_filevault_rotations ADD COLUMN requested_source text NOT NULL DEFAULT 'owner'
    CHECK (requested_source IN ('owner', 'schedule'));
ALTER TABLE mdm_filevault_rotations ADD CONSTRAINT mdm_filevault_rotations_requester_check
    CHECK ((requested_source = 'owner') = (requested_by IS NOT NULL));

-- brewmdm-migration: 075
-- from-digest: 983142237bb8512997ffe3d0ceee9f8a1c74cfa3d741da312f8efbf883e9c063
-- to-digest: f094060622503144eb4c3b6e7f32f5d7586285a733ab744c8cfbc41453c38802
-- Closed custody primitives only. Keep the existing FileVault constraint and
-- destructive-command constraint intact: neither contract is widened here.
-- Equality, not XML/key searching, refuses binary, entity, duplicate-key and
-- extra-field ways of smuggling a credential into durable command history.
-- Validate existing rows too: a database containing plaintext must fail closed,
-- not quietly carry that material into its next logical backup.
ALTER TABLE public.mdm_commands ADD CONSTRAINT mdm_commands_closed_sealed_body_check CHECK (
    request_type NOT IN ('SetRecoveryLock', 'ActivationLockBypassCode', 'AccountConfiguration', 'SetAutoAdminPassword')
    OR raw_payload = convert_to('BREWMDM-SEALED:' || request_type, 'UTF8')
    OR (
        -- The already-active Activation Lock fetch has no input credential.
        -- Admit only the exact canonical envelope emitted by that producer.
        request_type = 'ActivationLockBypassCode'
        AND command_uuid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND command_uuid <> '00000000-0000-0000-0000-000000000000'
        AND raw_payload = convert_to($xml$<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Command</key><dict><key>RequestType</key><string>ActivationLockBypassCode</string></dict><key>CommandUUID</key><string>$xml$ || command_uuid || $xml$</string></dict></plist>
$xml$, 'UTF8')
    )
);

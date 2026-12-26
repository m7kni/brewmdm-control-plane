-- brewmdm-migration: 322
-- from-digest: 8e44824f997ae482ff82906d077d3b9f8adcae245a8504475a5bc1c2b69baf56
-- to-digest: 18fb9843eceb77acaa95aadd97529130cae0fc9ca51d77f4061261ebb8d9a47f
-- Widen custom_role_capabilities_capability_check and audit_events_custom_role_check
-- to match authz.Grantable() for delegated script, software and device capabilities.

ALTER TABLE custom_role_capabilities
    DROP CONSTRAINT custom_role_capabilities_capability_check,
    ADD CONSTRAINT custom_role_capabilities_capability_check CHECK (capability IN (
        'access.read',
        'audit.read',
        'brew-configuration.manage',
        'brew-configuration.read',
        'catalogue.requests.manage',
        'catalogue.requests.read',
        'commands.read',
        'commands.run',
        'conformance.read',
        'custom-attributes.manage',
        'custom-attributes.read',
        'device-groups.manage',
        'device-groups.read',
        'device-secrets.reveal',
        'device.commands.cancel',
        'device.destructive',
        'diagnostics.manage',
        'endpoint.update.manage',
        'endpoint.update.read',
        'fleet.metadata.manage',
        'fleet.metadata.read',
        'fleet.metadata.redact',
        'fleet.read',
        'fleet.ring.manage',
        'fleet.ring.read',
        'governance.read',
        'mdm.location.read',
        'mdm.lost-mode.manage',
        'operations.cancel',
        'operations.create',
        'operations.read',
        'policy.read',
        'reports.manage',
        'reports.read',
        'scripts.manage',
        'scripts.run',
        'software.manage',
        'vetted-commands.run',
        'vulnerabilities.read'
    ));

-- Widen audit_events_custom_role_check to admit the same grantable vocabulary
-- in access.role.{created,updated,retired} deltas without revalidating older
-- audit rows.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_custom_role_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_custom_role_check CHECK (
    event_type NOT IN ('access.role.created', 'access.role.updated', 'access.role.retired') OR (
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion', 'revision', 'added', 'removed']
        AND data - ARRAY['schemaVersion', 'revision', 'added', 'removed'] = '{}'::jsonb
        AND data -> 'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data -> 'revision') = 'number'
        AND CASE WHEN data ->> 'revision' ~ '^[1-9][0-9]{0,18}$'
            THEN (data ->> 'revision')::numeric <= 9223372036854775807
            ELSE false END
        AND audit_custom_role_delta_valid(data -> 'added', data -> 'removed')
        -- Historical facts retain their original vocabulary if a capability is retired.
        AND ((data -> 'added') || (data -> 'removed')) <@ '[
            "access.read", "audit.read", "brew-configuration.manage",
            "brew-configuration.read", "catalogue.requests.manage", "catalogue.requests.read",
            "commands.read", "commands.run", "conformance.read",
            "custom-attributes.manage", "custom-attributes.read", "device-groups.manage",
            "device-groups.read", "device-secrets.reveal", "device.commands.cancel",
            "device.destructive", "diagnostics.manage", "endpoint.update.manage",
            "endpoint.update.read", "fleet.metadata.manage", "fleet.metadata.read",
            "fleet.metadata.redact", "fleet.read", "fleet.ring.manage",
            "fleet.ring.read", "governance.read", "mdm.location.read",
            "mdm.lost-mode.manage", "operations.cancel", "operations.create",
            "operations.read", "policy.read", "reports.manage",
            "reports.read", "scripts.manage", "scripts.run",
            "software.manage", "vetted-commands.run", "vulnerabilities.read"
        ]'::jsonb
        AND CASE event_type
            WHEN 'access.role.created' THEN data -> 'revision' = '1'::jsonb AND data -> 'added' <> '[]'::jsonb AND data -> 'removed' = '[]'::jsonb
            WHEN 'access.role.updated' THEN data -> 'revision' <> '1'::jsonb
            ELSE data -> 'revision' <> '1'::jsonb AND data -> 'added' = '[]'::jsonb AND data -> 'removed' = '[]'::jsonb
        END
    ) IS TRUE
) NOT VALID;

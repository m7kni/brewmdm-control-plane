-- #4716, #4672 and #4673 each widen the same three lists, so they are restated
-- once. Settings, platform defaults and package and App Store assignments join
-- the portable keys and the apply ledger. A fleet apply audit event may name
-- those kinds, and a console apply names a person or an agent credential.
ALTER TABLE fleet_config_resource_keys
    DROP CONSTRAINT fleet_config_resource_keys_resource_class_check,
    ADD CONSTRAINT fleet_config_resource_keys_resource_class_check
        CHECK (resource_class IN ('group', 'brewfile', 'ade_definition', 'profile_assignment', 'setting', 'platform_default', 'package_assignment', 'app_store_assignment'));
ALTER TABLE fleet_config_apply_mutations
    DROP CONSTRAINT fleet_config_apply_mutations_kind_check,
    ADD CONSTRAINT fleet_config_apply_mutations_kind_check
        CHECK (kind IN ('StaticGroup', 'DynamicGroup', 'Brewfile', 'ADEDefinition', 'ProfileAssignment', 'Setting', 'PlatformDefault', 'PackageAssignment', 'AppStoreAssignment'));

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_fleet_config_apply_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_fleet_config_apply_check CHECK (
    CASE
        WHEN event_type NOT IN ('fleet-config.resource.applied', 'policy.activated') THEN true
        WHEN event_type = 'policy.activated' AND data = '{}'::jsonb THEN
            actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
        ELSE (
            actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
            AND jsonb_typeof(data) = 'object'
            AND data->'schemaVersion' = '1'::jsonb
            AND (
                (event_type = 'policy.activated'
                    AND data->>'actorKind' = 'api-token' AND data->>'tokenScope' = 'fleet-config:apply'
                    AND jsonb_typeof(data->'tokenId') = 'string' AND data->>'tokenId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data ?& ARRAY['schemaVersion','actorKind','tokenId','tokenScope']
                    AND data - ARRAY['schemaVersion','actorKind','tokenId','tokenScope'] = '{}'::jsonb)
                OR (event_type = 'fleet-config.resource.applied'
                    AND jsonb_typeof(data->'receiptId') = 'string' AND data->>'receiptId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'kind' IN ('StaticGroup','DynamicGroup','Brewfile','ADEDefinition','ProfileAssignment','Setting','PlatformDefault','PackageAssignment','AppStoreAssignment')
                    AND data->>'action' IN ('create','update','delete','adopt')
                    AND (data->>'action' <> 'adopt' OR data->>'kind' <> 'Brewfile')
                    AND jsonb_typeof(data->'key') = 'string' AND data->>'key' ~ '^[a-z0-9]([a-z0-9-]{0,126}[a-z0-9])?$'
                    AND (
                        (data->>'actorKind' = 'api-token' AND data->>'tokenScope' = 'fleet-config:apply'
                            AND jsonb_typeof(data->'tokenId') = 'string' AND data->>'tokenId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                            AND data ?& ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action']
                            AND data - ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action'] = '{}'::jsonb)
                        OR (jsonb_typeof(data->'sourceRevision') = 'string' AND data->>'sourceRevision' ~ '^[0-9a-f]{40}$'
                            AND jsonb_typeof(data->'planDigest') = 'string' AND data->>'planDigest' ~ '^[0-9a-f]{64}$'
                            AND (
                                (data->>'actorKind' = 'user'
                                    AND jsonb_typeof(data->'sessionId') = 'string' AND data->>'sessionId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                    AND data ?& ARRAY['schemaVersion','actorKind','receiptId','sessionId','kind','key','action','sourceRevision','planDigest']
                                    AND data - ARRAY['schemaVersion','actorKind','receiptId','sessionId','kind','key','action','sourceRevision','planDigest'] = '{}'::jsonb)
                                OR (data->>'actorKind' = 'api-token' AND data->>'tokenScope' = 'agent:operations'
                                    AND jsonb_typeof(data->'tokenId') = 'string' AND data->>'tokenId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                    AND data ?& ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action','sourceRevision','planDigest']
                                    AND data - ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action','sourceRevision','planDigest'] = '{}'::jsonb)
                            ))
                    ))
            )
        ) IS TRUE
    END
) NOT VALID;

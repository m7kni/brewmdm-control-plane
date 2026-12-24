-- Names are explicitly attributed; no login, email or OIDC backfill is safe.
ALTER TABLE users ADD COLUMN display_name text,
    ADD COLUMN display_name_source text,
    ADD COLUMN display_name_updated_at timestamptz,
    ADD COLUMN display_name_updated_by_user_id uuid REFERENCES users(id),
    ADD CONSTRAINT users_display_name_source_check CHECK (
        (display_name IS NULL AND display_name_source IS NULL AND display_name_updated_at IS NULL AND display_name_updated_by_user_id IS NULL)
        OR (display_name IS NOT NULL AND length(display_name) BETWEEN 1 AND 200
            AND display_name_source IS NOT NULL AND display_name_source IN ('scim', 'owner-maintained')
            AND display_name_updated_at IS NOT NULL
            AND (display_name_source = 'scim' AND display_name_updated_by_user_id IS NULL
                OR display_name_source = 'owner-maintained' AND display_name_updated_by_user_id IS NOT NULL)));

DO $name_audit$
DECLARE
    constraint_name text;
    prior_expression text;
    name_event constant text := $event$event_type = 'user.display-name.changed'$event$;
    name_shape constant text := $shape$(
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND data ? 'mutation'
        AND data - 'mutation' = '{}'::jsonb
        AND jsonb_typeof(data->'mutation') = 'string'
        AND data->>'mutation' IN ('set', 'cleared')
    ) IS TRUE$shape$;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY[
        'audit_events_event_type_check', 'audit_events_check',
        'audit_events_actor_subject_check'
    ] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT prior_expression
        FROM pg_constraint
        WHERE conrelid = 'audit_events'::regclass
          AND conname = constraint_name AND contype = 'c';
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', constraint_name);
        EXECUTE format(
            'ALTER TABLE audit_events ADD CONSTRAINT %I CHECK (((%s) AND (%s)) OR (NOT (%s) AND (%s))) NOT VALID',
            constraint_name, name_event, name_shape, name_event, prior_expression
        );
    END LOOP;
END;
$name_audit$;

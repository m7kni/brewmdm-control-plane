-- brewmdm-migration: 048
-- from-digest: a6d08a8c03fe8c1fe3f7379ef3a47237616008851bcf20132f1c658446487b4c
-- to-digest: 4c5184c098f4d7ede54003639695a180435bc2c3dbb436512c7757465fe879ca
-- Fleet-as-code v2 apply. A persisted key outranks the derived imported key;
-- receipts and their mutation rows are the immutable apply ledger, binding the
-- token identity and minting user but never bearer material or its digest.
ALTER TABLE api_tokens ADD COLUMN apply_mint_gated boolean NOT NULL DEFAULT false;

CREATE TABLE fleet_config_apply_receipts (
    id uuid PRIMARY KEY,
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    token_id uuid NOT NULL REFERENCES api_tokens (id),
    token_scope text NOT NULL CHECK (token_scope = 'fleet-config:apply'),
    minted_by_user_id uuid NOT NULL REFERENCES users (id),
    instance_id uuid NOT NULL,
    source_revision text NOT NULL CHECK (source_revision ~ '^[0-9a-f]{40}$'),
    plan_digest bytea NOT NULL CHECK (octet_length(plan_digest) = 32),
    bundle_digest bytea NOT NULL CHECK (octet_length(bundle_digest) = 32),
    observed_state_digest bytea NOT NULL CHECK (octet_length(observed_state_digest) = 32),
    applied_at timestamptz NOT NULL,
    receipt bytea NOT NULL CHECK (octet_length(receipt) > 0)
);

CREATE TABLE fleet_config_apply_mutations (
    receipt_id uuid NOT NULL REFERENCES fleet_config_apply_receipts (id),
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    resource_key text NOT NULL CHECK (resource_key ~ '^[a-z0-9]([a-z0-9-]{0,126}[a-z0-9])?$'),
    kind text NOT NULL CHECK (kind IN ('StaticGroup', 'DynamicGroup', 'Brewfile')),
    action text NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    resource_id uuid NOT NULL,
    observed_revision bigint CHECK (observed_revision > 0),
    resulting_revision bigint CHECK (resulting_revision > 0),
    before_sha256 bytea CHECK (octet_length(before_sha256) = 32),
    after_sha256 bytea NOT NULL CHECK (octet_length(after_sha256) = 32),
    -- The complete signed revision a created or updated Brewfile published in
    -- this same transaction; the receipt binds it to the token and plan.
    policy_id uuid,
    policy_revision bigint,
    PRIMARY KEY (receipt_id, ordinal),
    FOREIGN KEY (policy_revision, policy_id) REFERENCES policy_baselines (revision, id),
    CHECK ((policy_id IS NULL) = (policy_revision IS NULL)),
    CHECK ((policy_revision IS NOT NULL) = (kind = 'Brewfile' AND action <> 'delete')),
    CHECK ((action = 'create') = (observed_revision IS NULL)),
    CHECK ((action = 'create') = (before_sha256 IS NULL)),
    CHECK ((action = 'delete') = (resulting_revision IS NULL))
);

CREATE TABLE fleet_config_resource_keys (
    resource_key text PRIMARY KEY CHECK (resource_key ~ '^[a-z0-9]([a-z0-9-]{0,126}[a-z0-9])?$'),
    resource_class text NOT NULL CHECK (resource_class IN ('group', 'brewfile')),
    resource_id uuid NOT NULL,
    -- Deferred: the key is persisted before the converged receipt exists, so the
    -- in-transaction replan resolves the new identity; commit still proves it.
    receipt_id uuid NOT NULL REFERENCES fleet_config_apply_receipts (id) DEFERRABLE INITIALLY DEFERRED,
    UNIQUE (resource_class, resource_id)
);

-- The application role holds no DELETE on groups, revisions, memberships or
-- Brewfiles. This is the only removal path, and only for an explicit absent
-- resource: any retained foreign-key reference (history, targeting, policy),
-- a live compiled policy, or another feature's setting that would otherwise
-- cascade raises foreign_key_violation and rolls the whole apply back.
CREATE FUNCTION fleet_config_delete_resource(target_class text, target_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF target_class = 'brewfile' THEN
        -- A Brewfile compiled into the live fleet head, or into the latest
        -- scoped activation for its group or device, still governs devices.
        IF EXISTS (
            SELECT 1 FROM public.brewfiles AS brewfile
            WHERE brewfile.id = target_id AND brewfile.compiled_policy_revision IS NOT NULL AND (
                brewfile.compiled_policy_revision = (SELECT state.current_baseline_revision FROM public.policy_state AS state WHERE state.singleton)
                OR (brewfile.target_group_id IS NOT NULL AND brewfile.compiled_policy_revision = (
                    SELECT max(activation.baseline_revision) FROM public.policy_scoped_activations AS activation
                    WHERE activation.selector_kind = 'group' AND activation.group_id = brewfile.target_group_id))
                OR (brewfile.target_device_id IS NOT NULL AND brewfile.compiled_policy_revision = (
                    SELECT max(activation.baseline_revision) FROM public.policy_scoped_activations AS activation
                    WHERE activation.selector_kind = 'device' AND activation.endpoint_id = brewfile.target_device_id))
            )
        ) THEN
            RAISE EXCEPTION 'Brewfile is compiled into live policy' USING ERRCODE = 'foreign_key_violation';
        END IF;
        DELETE FROM public.fleet_config_resource_keys WHERE resource_class = 'brewfile' AND resource_id = target_id;
        DELETE FROM public.brewfiles WHERE id = target_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'fleet configuration resource not found' USING ERRCODE = 'no_data_found';
        END IF;
    ELSIF target_class = 'group' THEN
        PERFORM 1 FROM public.device_groups WHERE id = target_id FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'fleet configuration resource not found' USING ERRCODE = 'no_data_found';
        END IF;
        -- Another feature's per-group setting would cascade silently.
        IF EXISTS (SELECT 1 FROM public.device_group_diagnostics_levels WHERE group_id = target_id) THEN
            RAISE EXCEPTION 'group carries another feature setting' USING ERRCODE = 'foreign_key_violation';
        END IF;
        DELETE FROM public.fleet_config_resource_keys WHERE resource_class = 'group' AND resource_id = target_id;
        DELETE FROM public.device_group_rule_evaluations WHERE group_id = target_id;
        DELETE FROM public.device_group_rules WHERE group_id = target_id;
        DELETE FROM public.device_group_mutation_receipts WHERE group_id = target_id;
        DELETE FROM public.device_group_brewfile_priorities WHERE group_id = target_id;
        DELETE FROM public.device_group_memberships WHERE group_id = target_id;
        -- The current-revision key is deferred; revisions go before their group.
        DELETE FROM public.device_group_revisions WHERE group_id = target_id;
        DELETE FROM public.device_groups WHERE id = target_id;
    ELSE
        RAISE EXCEPTION 'invalid fleet configuration resource class' USING ERRCODE = 'invalid_parameter_value';
    END IF;
END;
$$;

REVOKE ALL ON fleet_config_apply_receipts, fleet_config_apply_mutations, fleet_config_resource_keys FROM PUBLIC;
GRANT SELECT, INSERT ON fleet_config_apply_receipts, fleet_config_apply_mutations, fleet_config_resource_keys TO brewmdm_app;
REVOKE ALL ON FUNCTION fleet_config_delete_resource(text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fleet_config_delete_resource(text, uuid) TO brewmdm_app;

-- Apply mutations are audited as fleet-config.resource.applied, and a signed
-- revision an apply publishes is policy.activated carrying the token identity
-- and scope. Browser policy.activated keeps its empty data unchanged.
DO $fleet_apply_audit$
DECLARE
    constraint_name text;
    old_expression text;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY['audit_events_event_type_check','audit_events_actor_subject_check','audit_events_check','audit_events_check2'] LOOP
        SELECT pg_get_expr(conbin,conrelid) INTO STRICT old_expression FROM pg_constraint
        WHERE conrelid='audit_events'::regclass AND conname=constraint_name;
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I',constraint_name);
        EXECUTE format('ALTER TABLE audit_events ADD CONSTRAINT %I CHECK ((NOT (event_type = ''fleet-config.resource.applied'' OR (event_type = ''policy.activated'' AND data <> ''{}''::jsonb)) AND (%s)) OR event_type = ''fleet-config.resource.applied'' OR (event_type = ''policy.activated'' AND data <> ''{}''::jsonb)) NOT VALID',constraint_name,old_expression);
    END LOOP;
END $fleet_apply_audit$;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_fleet_config_apply_check CHECK (
    (event_type <> 'fleet-config.resource.applied' AND NOT (event_type = 'policy.activated' AND data <> '{}'::jsonb)) OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data->'schemaVersion' = '1'::jsonb AND data->>'actorKind' = 'api-token'
        AND data->>'tokenScope' = 'fleet-config:apply'
        AND jsonb_typeof(data->'tokenId') = 'string' AND data->>'tokenId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (
            (event_type = 'policy.activated'
                AND data ?& ARRAY['schemaVersion','actorKind','tokenId','tokenScope']
                AND data - ARRAY['schemaVersion','actorKind','tokenId','tokenScope'] = '{}'::jsonb)
            OR (event_type = 'fleet-config.resource.applied'
                AND data ?& ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action']
                AND data - ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action'] = '{}'::jsonb
                AND jsonb_typeof(data->'receiptId') = 'string' AND data->>'receiptId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'kind' IN ('StaticGroup','DynamicGroup','Brewfile')
                AND data->>'action' IN ('create','update','delete')
                AND jsonb_typeof(data->'key') = 'string' AND data->>'key' ~ '^[a-z0-9]([a-z0-9-]{0,126}[a-z0-9])?$')
        )
    ) IS TRUE
) NOT VALID;

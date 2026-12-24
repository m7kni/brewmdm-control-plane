-- brewmdm-migration: 017
-- from-digest: 89b8d61d9d0ea0ee5b457ecfbcfaa051e9c282a23ff7836e9e5c2a79bfd9379b
-- to-digest: a9ce725e254791ead788cd78997af97005761a942e8aa59069531179480507f2
ALTER TABLE mdm_profiles DROP CONSTRAINT mdm_profiles_source_check;
ALTER TABLE mdm_profiles ADD CONSTRAINT mdm_profiles_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc')) NOT VALID;

ALTER TABLE mdm_profile_deliveries DROP CONSTRAINT mdm_profile_deliveries_source_check;
ALTER TABLE mdm_profile_deliveries ADD CONSTRAINT mdm_profile_deliveries_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc')) NOT VALID;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mdm_declarations WHERE declaration_type = 'com.apple.configuration.legacy') THEN
        RAISE EXCEPTION 'BMC0181_LEGACY_DECLARATION_PREREQUISITE';
    END IF;
END
$$;

ALTER TABLE mdm_declarations ADD COLUMN origin text NOT NULL DEFAULT 'operator';
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_origin_check
    CHECK (origin IN ('operator', 'profile_route')) NOT VALID;
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_legacy_origin_check CHECK (
    (declaration_type = 'com.apple.configuration.legacy') = (origin = 'profile_route')
) NOT VALID;

CREATE TABLE mdm_profile_assignments (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    profile_identifier varchar(1024) NOT NULL CHECK (length(profile_identifier) > 0),
    desired_profile_id uuid REFERENCES mdm_profiles(id) ON DELETE RESTRICT,
    effective_profile_id uuid REFERENCES mdm_profiles(id) ON DELETE RESTRICT,
    desired_present boolean NOT NULL,
    desired_route text NOT NULL CHECK (desired_route IN ('imperative', 'declarative')),
    effective_route text CHECK (effective_route IN ('imperative', 'declarative')),
    route_reason text NOT NULL CHECK (route_reason IN (
        'imperative_below_product_floor', 'imperative_capability_unavailable',
        'imperative_generated_target_unavailable', 'declarative_profile_host_unavailable',
        'declarative_eligible'
    )),
    route_input_digest bytea NOT NULL CHECK (octet_length(route_input_digest) = 32),
    generation bigint NOT NULL CHECK (generation > 0),
    transition_state text NOT NULL CHECK (transition_state IN (
        'imperative_install_pending', 'imperative_remove_pending',
        'declarative_apply_pending', 'declarative_withdrawal_observation_pending',
        'declarative_withdrawal_pending', 'removal_verification_pending',
        'effective', 'absent', 'failed'
    )),
    profile_declaration_id uuid UNIQUE REFERENCES mdm_declarations(id) ON DELETE RESTRICT,
    authority_receipt_id uuid,
    blocking_predecessor_queue_id uuid REFERENCES mdm_enrolment_queue(id) ON DELETE SET NULL,
    retry_count integer NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    retry_after timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (enrolment_id, profile_identifier),
    CHECK ((desired_present AND desired_profile_id IS NOT NULL) OR (NOT desired_present AND desired_profile_id IS NULL))
);

CREATE TABLE mdm_profile_intent_receipts (
    id uuid PRIMARY KEY,
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    assignment_id uuid NOT NULL REFERENCES mdm_profile_assignments(id) ON DELETE CASCADE,
    generation bigint NOT NULL CHECK (generation > 0),
    actor_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    actor_session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE RESTRICT,
    authority text NOT NULL CHECK (authority IN ('operations.create', 'native_owner')),
    desired_profile_id uuid REFERENCES mdm_profiles(id) ON DELETE RESTRICT,
    desired_present boolean NOT NULL,
    authorised_profile_set_digest bytea NOT NULL CHECK (octet_length(authorised_profile_set_digest) = 32),
    response jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(response)='object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE mdm_profile_assignments
    ADD CONSTRAINT mdm_profile_assignments_authority_receipt_fkey
    FOREIGN KEY (authority_receipt_id) REFERENCES mdm_profile_intent_receipts(id) ON DELETE SET NULL
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE mdm_profile_documents (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    assignment_id uuid NOT NULL UNIQUE REFERENCES mdm_profile_assignments(id) ON DELETE CASCADE,
    profile_identifier varchar(1024) NOT NULL CHECK (length(profile_identifier) > 0),
    profile_uuid uuid NOT NULL UNIQUE,
    payload_uuid uuid NOT NULL UNIQUE,
    current_revision_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (enrolment_id, profile_identifier)
);

CREATE TABLE mdm_profile_document_revisions (
    id uuid PRIMARY KEY,
    document_id uuid NOT NULL REFERENCES mdm_profile_documents(id) ON DELETE RESTRICT,
    profile_id uuid NOT NULL UNIQUE REFERENCES mdm_profiles(id) ON DELETE RESTRICT,
    canonical_payload jsonb NOT NULL CHECK (jsonb_typeof(canonical_payload) = 'object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (id, document_id)
);

ALTER TABLE mdm_profile_documents
    ADD CONSTRAINT mdm_profile_documents_current_revision_fkey
    FOREIGN KEY (current_revision_id, id) REFERENCES mdm_profile_document_revisions(id, document_id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE mdm_profile_route_actions (
    id uuid PRIMARY KEY,
    assignment_id uuid NOT NULL REFERENCES mdm_profile_assignments(id) ON DELETE CASCADE,
    generation bigint NOT NULL CHECK (generation > 0),
    action text NOT NULL CHECK (action IN (
        'install', 'declarative_apply', 'withdrawal_observation',
        'withdrawal_sync', 'withdrawal_probe', 'remove',
        'install_observation', 'remove_observation', 'declarative_observation', 'predecessor_observation'
    )),
    profile_id uuid REFERENCES mdm_profiles(id) ON DELETE RESTRICT,
    declaration_id uuid REFERENCES mdm_declarations(id) ON DELETE RESTRICT,
    declaration_server_token text,
    pre_observation_queue_id uuid REFERENCES mdm_enrolment_queue(id) ON DELETE SET NULL,
    pre_observation_result_id uuid REFERENCES mdm_command_result_history(id) ON DELETE RESTRICT,
    withdrawal_manifest_generation bigint,
    withdrawal_declarations_token text,
    withdrawal_manifest_digest bytea CHECK (withdrawal_manifest_digest IS NULL OR octet_length(withdrawal_manifest_digest) = 32),
    sync_queue_id uuid REFERENCES mdm_enrolment_queue(id) ON DELETE SET NULL,
    manifest_witness_id uuid,
    probe_queue_id uuid REFERENCES mdm_enrolment_queue(id) ON DELETE SET NULL,
    probe_result_id uuid REFERENCES mdm_command_result_history(id) ON DELETE RESTRICT,
    state text NOT NULL CHECK (state IN ('pending', 'acknowledged', 'parked', 'refused')),
    profile_list_ownership text CHECK (profile_list_ownership IN ('absent', 'present_without_source', 'declarative_managed')),
    retry_count integer NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    retry_after timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (assignment_id, generation, action)
);

CREATE TABLE mdm_profile_manifest_witnesses (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    device_channel_id varchar(255) NOT NULL,
    assignment_id uuid NOT NULL REFERENCES mdm_profile_assignments(id) ON DELETE CASCADE,
    action_id uuid NOT NULL UNIQUE REFERENCES mdm_profile_route_actions(id) ON DELETE CASCADE,
    generation bigint NOT NULL CHECK (generation > 0),
    manifest_generation bigint NOT NULL CHECK (manifest_generation > 0),
    declarations_token text NOT NULL CHECK (length(declarations_token) > 0),
    manifest_digest bytea NOT NULL CHECK (octet_length(manifest_digest) = 32),
    served_at timestamptz NOT NULL,
    probe_queue_id uuid UNIQUE REFERENCES mdm_enrolment_queue(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE mdm_profile_route_actions
    ADD CONSTRAINT mdm_profile_route_actions_manifest_witness_fkey
    FOREIGN KEY (manifest_witness_id) REFERENCES mdm_profile_manifest_witnesses(id) ON DELETE RESTRICT
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE mdm_profile_command_ownership (
    queue_id uuid PRIMARY KEY REFERENCES mdm_enrolment_queue(id) ON DELETE CASCADE,
    assignment_id uuid NOT NULL REFERENCES mdm_profile_assignments(id) ON DELETE CASCADE,
    generation bigint NOT NULL CHECK (generation > 0),
    action_id uuid NOT NULL REFERENCES mdm_profile_route_actions(id) ON DELETE CASCADE,
    profile_id uuid REFERENCES mdm_profiles(id) ON DELETE RESTRICT,
    declaration_id uuid REFERENCES mdm_declarations(id) ON DELETE RESTRICT,
    command_uuid varchar(255) NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE mdm_profile_route_audit (
    id uuid PRIMARY KEY,
    event_type text NOT NULL CHECK (event_type IN (
        'mdm.profile.intent-saved', 'mdm.profile.route-selected',
        'mdm.profile.pppc-saved', 'mdm.profile.route-reselected',
        'mdm.profile.generation-retired', 'mdm.profile.declarative-removal'
    )),
    actor_user_id uuid REFERENCES users(id) ON DELETE RESTRICT,
    assignment_id uuid NOT NULL REFERENCES mdm_profile_assignments(id) ON DELETE CASCADE,
    generation bigint NOT NULL CHECK (generation > 0),
    route text CHECK (route IN ('imperative', 'declarative')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((event_type IN ('mdm.profile.intent-saved', 'mdm.profile.route-selected', 'mdm.profile.pppc-saved')) = (actor_user_id IS NOT NULL))
);

ALTER TABLE mdm_profile_deliveries
    ADD COLUMN assignment_generation bigint,
    ADD COLUMN selected_route text,
    ADD COLUMN profile_declaration_id uuid;
ALTER TABLE mdm_profile_deliveries
    ADD CONSTRAINT mdm_profile_deliveries_assignment_generation_check
        CHECK (assignment_generation IS NULL OR assignment_generation > 0) NOT VALID,
    ADD CONSTRAINT mdm_profile_deliveries_selected_route_check
        CHECK (selected_route IN ('imperative', 'declarative')) NOT VALID,
    ADD CONSTRAINT mdm_profile_deliveries_profile_declaration_fkey
        FOREIGN KEY (profile_declaration_id) REFERENCES mdm_declarations(id) ON DELETE RESTRICT NOT VALID;

CREATE INDEX mdm_profile_assignments_reconcile_idx
    ON mdm_profile_assignments (retry_after, updated_at, id)
    WHERE transition_state NOT IN ('effective', 'absent');
CREATE INDEX mdm_profile_route_actions_pending_idx
    ON mdm_profile_route_actions (updated_at, id) WHERE state = 'pending';

REVOKE ALL ON mdm_profile_assignments, mdm_profile_intent_receipts,
    mdm_profile_documents, mdm_profile_document_revisions, mdm_profile_route_actions,
    mdm_profile_manifest_witnesses, mdm_profile_command_ownership, mdm_profile_route_audit FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (desired_profile_id, effective_profile_id, desired_present,
    desired_route, effective_route, route_reason, route_input_digest, generation,
    transition_state, profile_declaration_id, authority_receipt_id,
    blocking_predecessor_queue_id, retry_count, retry_after, updated_at)
    ON mdm_profile_assignments TO brewmdm_app;
GRANT SELECT, INSERT ON mdm_profile_intent_receipts, mdm_profile_document_revisions,
    mdm_profile_manifest_witnesses, mdm_profile_command_ownership, mdm_profile_route_audit TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (current_revision_id) ON mdm_profile_documents TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (pre_observation_queue_id, pre_observation_result_id,
    withdrawal_manifest_generation, withdrawal_declarations_token, withdrawal_manifest_digest,
    sync_queue_id, manifest_witness_id, probe_queue_id, probe_result_id, state,
    profile_list_ownership, retry_count, retry_after, updated_at)
    ON mdm_profile_route_actions TO brewmdm_app;
-- The trusted mTLS executable uses one SELECT-only role for both declaration
-- assets and immutable profiles. These are the minimal additional relations
-- used by the exact assignment-bound profile query.
GRANT SELECT ON mdm_profiles, mdm_profile_assignments, mdm_declaration_revisions, mdm_profile_route_actions
    TO brewmdm_mdm_assets;

-- Extend the three existing closed audit predicates without re-stating or
-- weakening the historical vocabulary. This changes constraints only (no
-- columns hidden from sqlc); old events retain their exact prior predicates.
DO $profile_audit$
DECLARE
    constraint_name text;
    prior_expression text;
    profile_events constant text := $events$event_type IN (
        'mdm.profile.intent-saved', 'mdm.profile.route-selected',
        'mdm.profile.pppc-saved', 'mdm.profile.route-reselected',
        'mdm.profile.generation-retired', 'mdm.profile.declarative-removal')$events$;
    profile_shape constant text := $shape$(
        subject_id IS NOT NULL AND actor_device_id IS NULL
        AND ((event_type IN ('mdm.profile.intent-saved', 'mdm.profile.route-selected', 'mdm.profile.pppc-saved')) = (actor_user_id IS NOT NULL))
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion', 'generation', 'route']
        AND data - ARRAY['schemaVersion', 'generation', 'route'] = '{}'::jsonb
        AND data->'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data->'generation') = 'number'
        AND (data->>'generation') ~ '^[1-9][0-9]{0,18}$'
        AND (data->>'generation')::numeric <= 9223372036854775807
        AND data->>'route' IN ('imperative', 'declarative')
    ) IS TRUE$shape$;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY['audit_events_event_type_check', 'audit_events_check', 'audit_events_actor_subject_check'] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT prior_expression
        FROM pg_constraint WHERE conrelid = 'audit_events'::regclass AND conname = constraint_name AND contype = 'c';
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', constraint_name);
        EXECUTE format('ALTER TABLE audit_events ADD CONSTRAINT %I CHECK (((%s) AND (%s)) OR (NOT (%s) AND (%s))) NOT VALID',
            constraint_name, profile_events, profile_shape, profile_events, prior_expression);
    END LOOP;
END;
$profile_audit$;

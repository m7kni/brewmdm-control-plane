-- brewmdm-migration: 023
-- from-digest: 99fd685eaae5ec0a377e2fa4d8505a77e94b9b918c26a98b4d8a65365ed3ad21
-- to-digest: c8dac8cc4c67e96829d25c4cc73f7745764f4561e4fb7bba24d57e6cce398b74
-- Profile layering C1, from frozen LYI r2 plus r2.1.
CREATE TABLE mdm_layer_group_priorities (
    group_id uuid PRIMARY KEY REFERENCES device_groups (id),
    priority integer NOT NULL,
    priority_revision bigint NOT NULL CHECK (priority_revision > 0),
    last_expanded_revision bigint NOT NULL DEFAULT 0 CHECK (last_expanded_revision >= 0),
    assigned_by_user_id uuid NOT NULL REFERENCES users (id),
    assigned_at timestamptz NOT NULL
);
CREATE TABLE mdm_layer_group_priority_revisions (
    group_id uuid NOT NULL REFERENCES device_groups (id),
    priority_revision bigint NOT NULL CHECK (priority_revision > 0),
    priority integer NOT NULL,
    actor_user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    actor_session_id uuid NOT NULL REFERENCES sessions (id) ON DELETE RESTRICT,
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    assigned_at timestamptz NOT NULL,
    PRIMARY KEY (group_id, priority_revision)
);
CREATE TABLE mdm_layer_assignments (
    id uuid PRIMARY KEY,
    authoring_kind text NOT NULL CHECK (authoring_kind IN ('profile', 'native-declaration')),
    selector_kind text NOT NULL CHECK (selector_kind IN ('device', 'group')),
    enrolment_id uuid REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    group_id uuid REFERENCES device_groups (id),
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 1024),
    current_revision bigint NOT NULL CHECK (current_revision > 0),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    CHECK ((selector_kind = 'device') = (enrolment_id IS NOT NULL AND group_id IS NULL)),
    CHECK ((selector_kind = 'group') = (group_id IS NOT NULL AND enrolment_id IS NULL))
);
CREATE TABLE mdm_layer_assignment_revisions (
    assignment_id uuid NOT NULL REFERENCES mdm_layer_assignments (id) ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision > 0),
    state text NOT NULL CHECK (state IN ('claim', 'retracted')),
    profile_id uuid REFERENCES mdm_profiles (id) ON DELETE RESTRICT,
    declaration_revision_id uuid REFERENCES mdm_declaration_revisions (id) ON DELETE RESTRICT,
    absent_keys text[] NOT NULL DEFAULT '{}',
    actor_user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    actor_session_id uuid NOT NULL REFERENCES sessions (id) ON DELETE RESTRICT,
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (assignment_id, revision),
    CHECK (profile_id IS NULL OR declaration_revision_id IS NULL),
    CHECK (state = 'retracted' OR profile_id IS NOT NULL OR declaration_revision_id IS NOT NULL OR cardinality(absent_keys) > 0),
    CHECK (state = 'claim' OR (profile_id IS NULL AND declaration_revision_id IS NULL AND cardinality(absent_keys) = 0))
);
ALTER TABLE mdm_layer_assignments ADD CONSTRAINT mdm_layer_assignments_current_revision_fkey
    FOREIGN KEY (id, current_revision) REFERENCES mdm_layer_assignment_revisions (assignment_id, revision)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE mdm_layer_triggers (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('assignment', 'group_priority', 'route', 'enrolment',
        'adapter_version', 'correlation_resolution')),
    enrolment_id uuid, group_id uuid, assignment_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE mdm_layer_device_state (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    dirty_seq bigint NOT NULL DEFAULT 1 CHECK (dirty_seq > 0),
    evaluated_seq bigint NOT NULL DEFAULT 0 CHECK (evaluated_seq >= 0),
    accepted_generation bigint NOT NULL DEFAULT 0 CHECK (accepted_generation >= 0),
    accepted_revision_digest bytea CHECK (accepted_revision_digest IS NULL OR octet_length(accepted_revision_digest) = 32),
    accepted_evaluation_id uuid,
    latest_evaluation_id uuid,
    latest_sequence bigint NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'pending',
    targeting text NOT NULL DEFAULT 'none' CHECK (targeting IN ('live', 'carried-forward', 'none')),
    correlation_agent_device_id uuid,
    correlation_status text,
    adapter_version text,
    retry_after timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE mdm_layer_evaluations (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    sequence bigint NOT NULL CHECK (sequence > 0),
    status text NOT NULL CHECK (status IN ('selected', 'unchanged', 'conflict',
        'rejected-ambiguous-key', 'rejected-ambiguous-mapping', 'rejected-reserved-identity',
        'rejected-invalid-route', 'rejected-priority-unset', 'rejected-compile-invalid',
        'rejected-handoff-unsupported', 'legacy-direct-present',
        'unsupported-channel', 'target-unavailable')),
    targeting text NOT NULL CHECK (targeting IN ('live', 'carried-forward', 'none')),
    candidate_digest bytea CHECK (candidate_digest IS NULL OR octet_length(candidate_digest) = 32),
    adapter_version text NOT NULL,
    generation bigint CHECK (generation IS NULL OR generation > 0),
    retained_generation bigint NOT NULL CHECK (retained_generation >= 0),
    desired_route text CHECK (desired_route IN ('imperative', 'declarative')),
    route_reason text,
    claim_inputs jsonb NOT NULL CHECK (jsonb_typeof(claim_inputs) = 'array'),
    causing_revisions jsonb NOT NULL CHECK (jsonb_typeof(causing_revisions) = 'array'),
    withheld_changes jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(withheld_changes) = 'array'),
    unit_rejections jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(unit_rejections) = 'array'),
    rejection_claimants jsonb CHECK (rejection_claimants IS NULL OR jsonb_typeof(rejection_claimants) = 'array'),
    trigger_kinds text[] NOT NULL,
    evaluated_at timestamptz NOT NULL,
    UNIQUE (enrolment_id, sequence),
    UNIQUE (enrolment_id, generation),
    CHECK ((status = 'selected') = (generation IS NOT NULL))
);
CREATE TABLE mdm_layer_conflicts (
    evaluation_id uuid NOT NULL REFERENCES mdm_layer_evaluations (id) ON DELETE CASCADE,
    canonical_key text NOT NULL CHECK (canonical_key <> ''),
    claimants jsonb NOT NULL CHECK (jsonb_typeof(claimants) = 'array' AND jsonb_array_length(claimants) >= 2),
    PRIMARY KEY (evaluation_id, canonical_key)
);
CREATE TABLE mdm_layer_generation_entries (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    generation bigint NOT NULL CHECK (generation > 0),
    canonical_key text NOT NULL CHECK (canonical_key <> ''),
    desired text NOT NULL CHECK (desired IN ('present', 'absent')),
    value jsonb,
    source_assignment_id uuid NOT NULL,
    source_revision bigint NOT NULL,
    authoring_kind text NOT NULL,
    selector_kind text NOT NULL,
    selector_id text NOT NULL,
    selector_revision bigint,
    group_priority integer,
    group_priority_revision bigint,
    targeting text NOT NULL CHECK (targeting IN ('live', 'carried-forward')),
    suppressed jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(suppressed) = 'array'),
    compile_unit text,
    PRIMARY KEY (enrolment_id, generation, canonical_key),
    FOREIGN KEY (source_assignment_id, source_revision) REFERENCES mdm_layer_assignment_revisions (assignment_id, revision),
    CHECK ((desired = 'present') = (value IS NOT NULL AND compile_unit IS NOT NULL)),
    CHECK ((selector_kind = 'group') = (selector_revision IS NOT NULL AND group_priority IS NOT NULL AND group_priority_revision IS NOT NULL))
);
CREATE TABLE mdm_layer_units (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    compile_unit text NOT NULL,
    profile_assignment_id uuid NOT NULL UNIQUE REFERENCES mdm_profile_assignments (id) ON DELETE CASCADE,
    last_changed_generation bigint NOT NULL CHECK (last_changed_generation > 0),
    authority_generation bigint NOT NULL CHECK (authority_generation > 0),
    contributors_digest bytea NOT NULL CHECK (octet_length(contributors_digest) = 32),
    profile_id uuid REFERENCES mdm_profiles (id) ON DELETE RESTRICT,
    PRIMARY KEY (enrolment_id, compile_unit),
    CHECK (authority_generation >= last_changed_generation)
);
CREATE TABLE mdm_layer_enrolment_citations (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    cited_kind text NOT NULL CHECK (cited_kind IN ('group', 'assignment')),
    cited_id uuid NOT NULL,
    PRIMARY KEY (enrolment_id, cited_kind, cited_id)
);
CREATE INDEX mdm_layer_enrolment_citations_cited_idx ON mdm_layer_enrolment_citations (cited_kind, cited_id);
CREATE TABLE mdm_layer_control (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    composer_paused boolean NOT NULL DEFAULT false,
    reason text CHECK (reason IS NULL OR length(reason) BETWEEN 1 AND 512),
    changed_by_user_id uuid REFERENCES users (id),
    changed_at timestamptz,
    CHECK (NOT composer_paused OR (reason IS NOT NULL AND changed_by_user_id IS NOT NULL))
);
INSERT INTO mdm_layer_control (singleton) VALUES (true);
CREATE TABLE mdm_correlation_resolutions (
    id uuid PRIMARY KEY,
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices (device_channel_id) ON DELETE CASCADE ON UPDATE CASCADE,
    agent_device_id uuid REFERENCES managed_endpoints (id),
    resolution text NOT NULL CHECK (resolution IN ('bind', 'unbind')),
    actor_user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    actor_session_id uuid NOT NULL REFERENCES sessions (id) ON DELETE RESTRICT,
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    created_at timestamptz NOT NULL,
    CHECK ((resolution = 'bind') = (agent_device_id IS NOT NULL))
);
CREATE INDEX mdm_correlation_resolutions_latest_idx
    ON mdm_correlation_resolutions (device_channel_id, created_at DESC, id DESC);

-- The composer owns layer rows; direct profile APIs retain their existing path.
ALTER TABLE mdm_profile_assignments
    ADD COLUMN owner text NOT NULL DEFAULT 'direct' CHECK (owner IN ('direct', 'layer')),
    ADD COLUMN layer_generation bigint,
    ADD CONSTRAINT mdm_profile_assignments_layer_owner_check
        CHECK ((owner = 'layer') = (layer_generation IS NOT NULL));

CREATE FUNCTION mdm_profile_assignment_adopt_layer()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF OLD.owner <> 'direct' OR NEW.owner <> 'layer'
       OR OLD.desired_present OR OLD.transition_state <> 'absent'
       OR OLD.blocking_predecessor_queue_id IS NOT NULL
       OR EXISTS (SELECT 1 FROM public.mdm_profile_command_ownership ownership
                  JOIN public.mdm_enrolment_queue queue ON queue.id = ownership.queue_id
                  WHERE ownership.assignment_id = OLD.id AND queue.state IN ('queued', 'in_flight'))
       OR EXISTS (SELECT 1 FROM public.mdm_profile_documents document WHERE document.assignment_id = OLD.id) THEN
        RAISE EXCEPTION 'layer adoption refused';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_profile_assignment_adopt_layer_guard
    BEFORE UPDATE OF owner ON mdm_profile_assignments
    FOR EACH ROW EXECUTE FUNCTION mdm_profile_assignment_adopt_layer();

ALTER TABLE mdm_profile_intent_receipts
    ALTER COLUMN actor_user_id DROP NOT NULL,
    ALTER COLUMN actor_session_id DROP NOT NULL,
    ADD COLUMN layer_evaluation_id uuid REFERENCES mdm_layer_evaluations (id);
ALTER TABLE mdm_profile_intent_receipts
    DROP CONSTRAINT mdm_profile_intent_receipts_authority_check;
ALTER TABLE mdm_profile_intent_receipts
    ADD CONSTRAINT mdm_profile_intent_receipts_authority_check
        CHECK (authority IN ('operations.create', 'native_owner', 'layer_composition')),
    ADD CONSTRAINT mdm_profile_intent_receipts_layer_actor_check
        CHECK (
            (authority = 'layer_composition' AND actor_user_id IS NULL
                AND actor_session_id IS NULL AND layer_evaluation_id IS NOT NULL)
            OR
            (authority <> 'layer_composition' AND actor_user_id IS NOT NULL
                AND actor_session_id IS NOT NULL AND layer_evaluation_id IS NULL)
        );

ALTER TABLE mdm_profile_documents
    ALTER COLUMN assignment_id DROP NOT NULL,
    ADD COLUMN layer_assignment_id uuid UNIQUE REFERENCES mdm_layer_assignments (id),
    ADD CONSTRAINT mdm_profile_documents_assignment_owner_check
        CHECK ((assignment_id IS NULL) <> (layer_assignment_id IS NULL));

ALTER TABLE mdm_profiles DROP CONSTRAINT mdm_profiles_source_check;
ALTER TABLE mdm_profiles ADD CONSTRAINT mdm_profiles_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc', 'editor_filevault', 'layer_compiled')) NOT VALID;
ALTER TABLE mdm_profile_deliveries DROP CONSTRAINT mdm_profile_deliveries_source_check;
ALTER TABLE mdm_profile_deliveries ADD CONSTRAINT mdm_profile_deliveries_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc', 'editor_filevault', 'layer_compiled')) NOT VALID;

ALTER TABLE mdm_profile_route_audit DROP CONSTRAINT mdm_profile_route_audit_event_type_check;
ALTER TABLE mdm_profile_route_audit ADD CONSTRAINT mdm_profile_route_audit_event_type_check
    CHECK (event_type IN ('mdm.profile.intent-saved', 'mdm.profile.route-selected',
        'mdm.profile.pppc-saved', 'mdm.profile.filevault-saved', 'mdm.profile.route-reselected',
        'mdm.profile.generation-retired', 'mdm.profile.declarative-removal',
        'mdm.profile.layer-composed')) NOT VALID;

REVOKE ALL ON mdm_layer_group_priorities, mdm_layer_group_priority_revisions,
    mdm_layer_assignments, mdm_layer_assignment_revisions, mdm_layer_triggers,
    mdm_layer_device_state, mdm_layer_evaluations, mdm_layer_conflicts,
    mdm_layer_generation_entries, mdm_layer_units, mdm_layer_enrolment_citations,
    mdm_layer_control, mdm_correlation_resolutions FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_layer_group_priorities, mdm_layer_group_priority_revisions,
    mdm_layer_assignments, mdm_layer_assignment_revisions, mdm_layer_triggers,
    mdm_layer_device_state, mdm_layer_evaluations, mdm_layer_conflicts,
    mdm_layer_generation_entries, mdm_layer_units, mdm_layer_enrolment_citations,
    mdm_correlation_resolutions TO brewmdm_app;
GRANT SELECT, UPDATE (composer_paused, reason, changed_by_user_id, changed_at)
    ON mdm_layer_control TO brewmdm_app;
GRANT UPDATE (current_revision) ON mdm_layer_assignments TO brewmdm_app;
GRANT UPDATE (priority, priority_revision, last_expanded_revision, assigned_by_user_id, assigned_at)
    ON mdm_layer_group_priorities TO brewmdm_app;
GRANT UPDATE (dirty_seq, evaluated_seq, accepted_generation, accepted_revision_digest,
    accepted_evaluation_id, latest_evaluation_id, latest_sequence, status, targeting,
    correlation_agent_device_id, correlation_status, adapter_version, retry_after, updated_at)
    ON mdm_layer_device_state TO brewmdm_app;
GRANT UPDATE (last_changed_generation, authority_generation, contributors_digest, profile_id)
    ON mdm_layer_units TO brewmdm_app;
GRANT DELETE ON mdm_layer_triggers, mdm_layer_enrolment_citations TO brewmdm_app;
GRANT UPDATE (owner, layer_generation) ON mdm_profile_assignments TO brewmdm_app;

-- Layer events extend the existing profile and FileVault audit predicates.
-- The composition event has its own closed shape; the other events gain their
-- detailed data contracts with their emitting authoring/composer packets.
DO $layer_audit$
DECLARE
    constraint_name text;
    prior_expression text;
    layer_events constant text := $events$event_type IN (
        'mdm.profile.layer-composed', 'mdm.layer.targeting-carried',
        'mdm.layer.unit-rejected', 'mdm.correlation.resolved',
        'mdm.layer.composer-paused', 'mdm.layer.composer-resumed')$events$;
    layer_shape constant text := $shape$(
        actor_device_id IS NULL
        AND ((event_type IN ('mdm.correlation.resolved',
                'mdm.layer.composer-paused', 'mdm.layer.composer-resumed'))
             = (actor_user_id IS NOT NULL))
        AND (event_type IN ('mdm.layer.composer-paused', 'mdm.layer.composer-resumed')
             OR subject_id IS NOT NULL)
        AND jsonb_typeof(data) = 'object'
        AND data->'schemaVersion' = '1'::jsonb
        AND (event_type <> 'mdm.profile.layer-composed' OR (
            data ?& ARRAY['schemaVersion', 'generation', 'route', 'evaluationId',
                'causes', 'causesTruncated', 'causesDigest']
            AND data - ARRAY['schemaVersion', 'generation', 'route', 'evaluationId',
                'causes', 'causesTruncated', 'causesDigest'] = '{}'::jsonb
            AND brewmdm_filevault_positive_bigint(data->'generation')
            AND data->>'route' IN ('imperative', 'declarative')
            AND jsonb_typeof(data->'evaluationId') = 'string'
            AND data->>'evaluationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND CASE WHEN jsonb_typeof(data->'causes') = 'array'
                THEN jsonb_array_length(data->'causes') <= 64 ELSE false END
            AND jsonb_typeof(data->'causesTruncated') = 'boolean'
            AND jsonb_typeof(data->'causesDigest') = 'string'
            AND data->>'causesDigest' ~ '^[0-9a-f]{64}$'
        ))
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
            constraint_name, layer_events, layer_shape, layer_events, prior_expression
        );
    END LOOP;
END;
$layer_audit$;

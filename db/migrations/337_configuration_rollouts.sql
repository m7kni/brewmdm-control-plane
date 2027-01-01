-- brewmdm-migration: 337
-- from-digest: 1e67a80f20bd70d011f385cdb2c65832a712ffe60ddb7b14333807a00a28a587
-- to-digest: b6db69a0a8fb7c220139a8a04659435c55c5c6b5597e33c2e1b70445377c1819
-- An approved rollout owns a disjoint pilot and expansion workload. Only its progression fields
-- are mutable. The accepted configuration revision and target generations
-- remain tied to the original, immutable preview.
CREATE TABLE mdm_configuration_rollouts (
    id uuid PRIMARY KEY,
    actor_user_id uuid NOT NULL REFERENCES users(id),
    approved_session_id uuid NOT NULL,
    pilot_workload_id uuid NOT NULL UNIQUE,
    final_workload_id uuid NOT NULL UNIQUE,
    pilot_preview_id uuid NOT NULL UNIQUE REFERENCES mdm_cohort_previews(id),
    final_preview_id uuid NOT NULL UNIQUE,
    final_request jsonb NOT NULL CHECK (jsonb_typeof(final_request)='object'),
    final_targets jsonb NOT NULL CHECK (jsonb_typeof(final_targets)='object'),
    configuration_digest bytea NOT NULL CHECK (octet_length(configuration_digest)=32),
    pilot_publication_id uuid NOT NULL UNIQUE REFERENCES mdm_cohort_publications(id),
    final_publication_id uuid UNIQUE REFERENCES mdm_cohort_publications(id),
    approved_at timestamptz NOT NULL,
    advance_after timestamptz NOT NULL CHECK (advance_after > approved_at),
    maximum_failure_percent integer NOT NULL CHECK (maximum_failure_percent BETWEEN 0 AND 100),
    progression text NOT NULL CHECK (progression IN ('approval', 'scheduled')),
    status text NOT NULL CHECK (status IN ('monitoring', 'approval-needed', 'halted', 'expanded')),
    last_checked_at timestamptz,
    halt_reason text CHECK (halt_reason IN ('failure-rate', 'scope-changed', 'authority-lost')),
    CONSTRAINT mdm_configuration_rollouts_progress_check CHECK (
        (status = 'halted') = (halt_reason IS NOT NULL)
        AND (status = 'expanded') = (final_publication_id IS NOT NULL)
        AND (status <> 'approval-needed' OR progression = 'approval')
        AND pilot_preview_id <> final_preview_id
        AND pilot_workload_id <> final_workload_id
    )
);

CREATE INDEX mdm_configuration_rollouts_monitoring_idx
    ON mdm_configuration_rollouts (last_checked_at NULLS FIRST, id) WHERE status IN ('monitoring', 'approval-needed');

REVOKE ALL ON mdm_configuration_rollouts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_configuration_rollouts TO brewmdm_app;
GRANT UPDATE (status, halt_reason, final_publication_id, last_checked_at) ON mdm_configuration_rollouts TO brewmdm_app;

ALTER TABLE mdm_cohort_previews
    ADD COLUMN staged_rollout_id uuid REFERENCES mdm_configuration_rollouts(id),
    DROP CONSTRAINT mdm_cohort_previews_check1,
    ADD CONSTRAINT mdm_cohort_previews_provenance_check
        CHECK (num_nonnulls(session_id, agent_use_id, staged_rollout_id) = 1);

ALTER TABLE mdm_cohort_publications
    ADD COLUMN staged_rollout_id uuid REFERENCES mdm_configuration_rollouts(id),
    DROP CONSTRAINT mdm_cohort_publications_provenance_check,
    ADD CONSTRAINT mdm_cohort_publications_provenance_check CHECK (
        (session_id IS NOT NULL AND num_nonnulls(credential_id, oidc_identity_id) = 1 AND agent_use_id IS NULL AND staged_rollout_id IS NULL)
        OR (session_id IS NULL AND credential_id IS NULL AND oidc_identity_id IS NULL AND num_nonnulls(agent_use_id, staged_rollout_id) = 1)
    );

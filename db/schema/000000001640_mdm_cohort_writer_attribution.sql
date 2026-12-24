-- Preserve immutable browser provenance and add the real delegated writer.
ALTER TABLE mdm_cohort_publications
    ALTER COLUMN session_id DROP NOT NULL,
    ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id),
    DROP CONSTRAINT mdm_cohort_publications_provenance_check;
ALTER TABLE mdm_cohort_publications
    ADD CONSTRAINT mdm_cohort_publications_provenance_check CHECK (
        (session_id IS NOT NULL AND num_nonnulls(credential_id, oidc_identity_id) = 1 AND agent_use_id IS NULL)
        OR (session_id IS NULL AND credential_id IS NULL AND oidc_identity_id IS NULL AND agent_use_id IS NOT NULL)
    );

-- Direct-only withdrawals have no publication, but still name the admitted use.
ALTER TABLE mdm_configuration_withdrawal_receipts
    ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);

-- Approvals stay single-use for the named mutation and issuing Owner, not for
-- whichever browser session or credential supplied the acknowledgement.
ALTER TABLE mdm_update_deadline_acknowledgements
    ALTER COLUMN session_id DROP NOT NULL,
    ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id),
    ADD CONSTRAINT mdm_update_deadline_acknowledgements_actor_check
        CHECK (num_nonnulls(session_id, agent_use_id) = 1);

-- brewmdm-migration: 177
-- from-digest: d3c81d09d2f60d2f0ed1955471662e69078f6c1e3bd7d9bd045fe3c283ad6fb3
-- to-digest: 46f9252434364beff5bebcd0bc0e771ea1bcf811f09c779f2a08277e79142fc8

-- Session proof generation and OIDC cohort provenance (#1668, slice 3 of the
-- external identity provider design #1656).
--
-- proof_generation advances whenever a session's elevated access is ended. An
-- identity-provider step-up records the generation it starts under and can
-- complete only while the locked session still carries it, so a callback begun
-- before End now never reopens the window. A sign-in attempt records none, and
-- an attempt from before this step has none, so neither can elevate a session.
ALTER TABLE sessions ADD COLUMN proof_generation bigint NOT NULL DEFAULT 1 CHECK (proof_generation > 0);
ALTER TABLE oidc_authorization_attempts
    ADD COLUMN step_up_proof_generation bigint CHECK (step_up_proof_generation IS NULL OR step_up_proof_generation > 0);

-- A cohort publication names the exact sign-in proof that accepted it: the
-- passkey credential of a passkey session, or the OIDC identity of an OIDC
-- session. Existing publications keep their credential; the receipt
-- immutability triggers are untouched.
ALTER TABLE mdm_cohort_publications ALTER COLUMN credential_id DROP NOT NULL;
ALTER TABLE mdm_cohort_publications ADD COLUMN oidc_identity_id uuid;
ALTER TABLE mdm_cohort_publications ADD CONSTRAINT mdm_cohort_publications_oidc_identity_fkey
    FOREIGN KEY (oidc_identity_id, actor_user_id) REFERENCES oidc_identities (id, user_id);
ALTER TABLE mdm_cohort_publications ADD CONSTRAINT mdm_cohort_publications_provenance_check
    CHECK (num_nonnulls(credential_id, oidc_identity_id) = 1);
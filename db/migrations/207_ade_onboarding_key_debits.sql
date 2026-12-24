-- brewmdm-migration: 207
-- from-digest: 51b8d9da330de98b47549a10ad389ec60e39d739894c3ea4a97cb7a84542ca19
-- to-digest: 223cfa607747f2a3e2e8026d153213ceb0bfb09fbf3d261160fc50d516ebb47c

-- Existing keys may have unattributed Validate history. Retain the evidence
-- and mark which keys existed at cutover; do not infer a debit or a clean key.
ALTER TABLE mdm_ade_onboarding_key_custody
    ADD COLUMN validate_budget_preexisting boolean NOT NULL DEFAULT true;
ALTER TABLE mdm_ade_onboarding_key_custody
    ALTER COLUMN validate_budget_preexisting SET DEFAULT false;

ALTER TABLE mdm_ade_onboarding_attempts
    ADD COLUMN validate_key_id uuid REFERENCES mdm_ade_onboarding_key_custody(key_id) ON DELETE RESTRICT,
    ADD COLUMN validate_policy text,
    ADD CONSTRAINT mdm_ade_onboarding_attempts_validate_identity CHECK (
        (attempt_kind = 'start' AND validate_key_id IS NULL AND validate_policy IS NULL)
        OR (attempt_kind = 'validate' AND validate_key_id IS NOT NULL
            AND validate_policy IS NOT DISTINCT FROM 'b6ad091290d9e32c9a380d24dc36c95bac53f794acaf6c50a1b1eed372d9fc7e')
    ) NOT VALID;
-- NOT VALID preserves existing unkeyed evidence, but still rejects new
-- unkeyed Validate writes (including an older worker) and incompatible policy.
CREATE INDEX mdm_ade_onboarding_attempt_validate_key
    ON mdm_ade_onboarding_attempts (validate_key_id) WHERE validate_key_id IS NOT NULL;

CREATE FUNCTION refuse_mdm_ade_onboarding_attempt_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'ADE onboarding attempts are append-only';
END;
$$;
CREATE TRIGGER mdm_ade_onboarding_attempt_append_only
    BEFORE UPDATE OR DELETE ON mdm_ade_onboarding_attempts FOR EACH ROW
    EXECUTE FUNCTION refuse_mdm_ade_onboarding_attempt_mutation();
-- The existing cohort source guard already refuses TRUNCATE.

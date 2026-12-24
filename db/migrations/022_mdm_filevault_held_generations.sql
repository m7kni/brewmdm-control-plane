-- brewmdm-migration: 022
-- from-digest: 5b113b10d9c67441b6fab26a5e7dd7f023382eeede32b1eb2bfacbd50f082112
-- to-digest: 99fd685eaae5ec0a377e2fa4d8505a77e94b9b918c26a98b4d8a65365ed3ad21
-- Preserve anomalous generations without weakening uniqueness for active states.
ALTER TABLE mdm_filevault_prk_escrow
    DROP CONSTRAINT mdm_filevault_prk_escrow_state_check;
ALTER TABLE mdm_filevault_prk_escrow
    ADD CONSTRAINT mdm_filevault_prk_escrow_state_check
    CHECK (state IN ('current', 'previous', 'rotation_candidate', 'held'));
DROP INDEX mdm_filevault_prk_escrow_state_idx;
CREATE UNIQUE INDEX mdm_filevault_prk_escrow_state_idx
    ON mdm_filevault_prk_escrow (device_channel_id, state)
    WHERE state IN ('current', 'previous', 'rotation_candidate');
CREATE INDEX mdm_filevault_prk_escrow_held_idx
    ON mdm_filevault_prk_escrow (device_channel_id) WHERE state = 'held';

ALTER TABLE mdm_filevault_status
    DROP CONSTRAINT mdm_filevault_status_last_rejection_reason_check;
ALTER TABLE mdm_filevault_status
    ADD CONSTRAINT mdm_filevault_status_last_rejection_reason_check
    CHECK (last_rejection_reason IN (
        'malformed_cms', 'algorithm_refused', 'unknown_recipient', 'decrypt_failed',
        'device_mismatch', 'cross_device_replay', 'oversize',
        'unbound_rotate_result', 'unexpected_secret_key', 'escrow_capacity_exceeded'
    ));

-- 021 already wrapped the historical audit expression for FileVault events.
-- Change only the first unexpected_secret_key array member, which belongs to
-- prk-escrow-rejected; the later member belongs to escrow-anomaly. Re-parse the
-- updated expression without adding another wrapper.
DO $filevault_held_audit$
DECLARE
    constraint_name text;
    prior_expression text;
    widened_expression text;
    old_member constant text := $member$'unexpected_secret_key'::text$member$;
    new_members constant text := $members$'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text$members$;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY[
        'audit_events_event_type_check', 'audit_events_check',
        'audit_events_actor_subject_check'
    ] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT prior_expression
        FROM pg_constraint
        WHERE conrelid = 'audit_events'::regclass
          AND conname = constraint_name AND contype = 'c';
        IF position(old_member IN prior_expression) = 0
            OR position('escrow_capacity_exceeded' IN prior_expression) > 0 THEN
            RAISE EXCEPTION 'unexpected FileVault audit shape in %', constraint_name;
        END IF;
        widened_expression := regexp_replace(prior_expression,
            $pattern$'unexpected_secret_key'::text$pattern$, new_members);
        IF widened_expression = prior_expression THEN
            RAISE EXCEPTION 'FileVault audit reason unchanged in %', constraint_name;
        END IF;
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', constraint_name);
        EXECUTE format('ALTER TABLE audit_events ADD CONSTRAINT %I CHECK (%s) NOT VALID',
            constraint_name, widened_expression);
    END LOOP;
END;
$filevault_held_audit$;

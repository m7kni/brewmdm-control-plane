-- sqlc parses schema fragments lexically, before the numerically earlier
-- endpoint schema. Dynamic SQL keeps that parse order independent while the
-- whole-schema application still executes this after claim creation.
DO $$
BEGIN
    IF to_regclass('public.device_enrollment_claims') IS NOT NULL THEN
        EXECUTE $statement$
            ALTER TABLE device_enrollment_claims
                ADD COLUMN completion_refusal_reason text,
                ADD COLUMN completion_refused_at timestamptz,
                ADD CONSTRAINT device_enrollment_claims_completion_refusal_check CHECK (
                    (completion_refusal_reason IS NULL AND completion_refused_at IS NULL)
                    OR (
                        completion_refusal_reason = 'active-name-conflict'
                        AND completion_refused_at IS NOT NULL
                    )
                )
        $statement$;
        EXECUTE $statement$
            CREATE INDEX device_enrollment_claims_completion_refusal_queue_idx
                ON device_enrollment_claims (completion_refused_at DESC, id DESC)
                WHERE status = 'approved' AND completion_refusal_reason IS NOT NULL
        $statement$;
        EXECUTE $statement$
            GRANT UPDATE (completion_refusal_reason, completion_refused_at)
                ON device_enrollment_claims TO brewmdm_app
        $statement$;
    END IF;
END $$;

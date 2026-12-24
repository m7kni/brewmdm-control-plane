-- brewmdm-migration: 126
-- from-digest: fc4ba0eedb8d7e57758c130dd2e58a911403a9afc7ae97493de3d72b293a196f
-- to-digest: 2a947e825c4785753aaa354b2e5b50fca3062aa6a6a7f627d6e253615a9020ea

-- A fresh native Owner can use a replacement token only after verifying the
-- existing exact provider claim. A new generation fences displaced candidates.
ALTER TABLE mdm_apps_books_registration_dispatches
    ADD COLUMN candidate_generation bigint NOT NULL DEFAULT 0 CHECK (candidate_generation >= 0),
    ADD COLUMN recovered_candidate_sha256 bytea,
    ADD CONSTRAINT mdm_apps_books_registration_recovered_candidate CHECK (
        recovered_candidate_sha256 IS NULL OR (
            octet_length(recovered_candidate_sha256) = 32 AND candidate_generation > 0
            AND operation = 'verify' AND browser_session_id IS NOT NULL
        )
    );

CREATE UNIQUE INDEX mdm_apps_books_registration_recovery_generation
    ON mdm_apps_books_registration_dispatches (unit_id, candidate_generation DESC)
    WHERE recovered_candidate_sha256 IS NOT NULL;

CREATE FUNCTION mdm_apps_books_registration_receipt_once() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF (OLD.provider_verified_at IS NOT NULL AND OLD.provider_verified_at IS DISTINCT FROM NEW.provider_verified_at)
        OR (OLD.activated_at IS NOT NULL AND OLD.activated_at IS DISTINCT FROM NEW.activated_at) THEN
        RAISE EXCEPTION 'apps and books registration receipts are immutable once recorded';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION mdm_apps_books_registration_receipt_once() FROM PUBLIC;
CREATE TRIGGER mdm_apps_books_registration_receipt_once
    BEFORE UPDATE ON mdm_apps_books_registration_dispatches
    FOR EACH ROW EXECUTE FUNCTION mdm_apps_books_registration_receipt_once();

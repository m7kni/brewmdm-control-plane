-- Each kind maps app-defined identifiers to internal declaration IDs. JSONB
-- gives each identifier one slot per kind. A stored ID does not admit an asset
-- for delivery; the caller must resolve the type and existing asset authority.
ALTER TABLE public.mdm_apps_books_group_assignments
    ADD COLUMN credential_refs jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD CONSTRAINT mdm_apps_books_group_credential_refs_check CHECK ((
        CASE
            WHEN jsonb_typeof(credential_refs) <> 'object' THEN false
            WHEN credential_refs - ARRAY['password', 'identity', 'certificate'] <> '{}'::jsonb THEN false
            WHEN jsonb_path_exists(credential_refs, 'strict $.* ? (@.type() != "object")') THEN false
            ELSE NOT jsonb_path_exists(credential_refs, 'strict $.*.keyvalue() ? (
                !(@.key like_regex "[^[:space:]\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")
                || @.value.type() != "string"
                || !(@.value like_regex "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
                || @.value == "00000000-0000-0000-0000-000000000000"
            )')
        END
    ) IS TRUE);

-- sqlc parses the complete migration directory for every store package. Dynamic
-- SQL keeps non-endpoint packages independent of endpoint creation order.
DO $$
BEGIN
    IF to_regclass('public.device_authentication_challenges') IS NOT NULL THEN
        EXECUTE $statement$
            ALTER TABLE device_authentication_challenges
                ADD COLUMN platform text,
                ADD COLUMN homebrew_prefix text,
                ADD CONSTRAINT device_authentication_challenges_platform_prefix_pair_check
                    CHECK ((purpose = 'claim-consumption') = (platform IS NOT NULL) AND (platform IS NULL) = (homebrew_prefix IS NULL)),
                ADD CONSTRAINT device_authentication_challenges_platform_prefix_platform_check
                    CHECK (platform IS NULL OR platform IN ('macos', 'linux')),
                ADD CONSTRAINT device_authentication_challenges_platform_prefix_binding_check
                    CHECK (platform IS NULL OR (platform = 'macos' AND homebrew_prefix = '/opt/homebrew') OR (platform = 'linux' AND homebrew_prefix <> '/opt/homebrew'))
        $statement$;
    END IF;
END $$;

DO $$
BEGIN
    IF to_regclass('public.managed_endpoints') IS NOT NULL THEN
        EXECUTE $statement$
            ALTER TABLE managed_endpoints
                ADD COLUMN platform text,
                ADD COLUMN homebrew_prefix text,
                ADD CONSTRAINT managed_endpoints_platform_prefix_pair_check
                    CHECK ((platform IS NULL) = (homebrew_prefix IS NULL)),
                ADD CONSTRAINT managed_endpoints_platform_prefix_platform_check
                    CHECK (platform IS NULL OR platform IN ('macos', 'linux')),
                ADD CONSTRAINT managed_endpoints_platform_prefix_binding_check
                    CHECK (platform IS NULL OR (platform = 'macos' AND homebrew_prefix = '/opt/homebrew') OR (platform = 'linux' AND homebrew_prefix <> '/opt/homebrew'))
        $statement$;
    END IF;
END $$;

-- brewmdm-migration: 315
-- from-digest: 479f09ae1e1a50b4b3fad12ec04d173b2cf51fc95f4287e1a63f51a1791d7079
-- to-digest: a31f01a15783559b855c04706c8b751956329fc612293fb0f45072d52ffb1143
-- Challenges and sessions share this closed set check. Linux formula
-- operations use the ordinary signed policy and no paired policy readers.
CREATE OR REPLACE FUNCTION public.policy_reader_tier(tokens text[]) RETURNS text LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
    SELECT CASE
    WHEN tokens=ARRAY['linux-formula-operations-reader/v1','upgrade-safety-reader/v1',
        'version-ceilings-enforcement/v1','version-locking-visibility/v1'] THEN 'ordinary'
    WHEN tokens=ARRAY['local-homebrew-writes-reader/v1','managed-scripts-reader/v3','managed-tap-trust-reader/v3',
        'upgrade-safety-reader/v1','version-ceilings-enforcement/v1','version-locking-projection-reader/v1',
        'version-locking-visibility/v1'] THEN 'combined'
    WHEN tokens=ARRAY['local-homebrew-writes-reader/v1','managed-scripts-reader/v3','upgrade-safety-reader/v1',
        'version-ceilings-enforcement/v1','version-locking-visibility/v1'] THEN 'scripts'
    WHEN tokens=ARRAY['local-homebrew-writes-reader/v1','upgrade-safety-reader/v1','version-locking-projection-reader/v1',
        'version-locking-visibility/v1'] THEN 'projection'
    WHEN tokens=array_remove(ARRAY[
        CASE WHEN 'local-homebrew-writes-reader/v1'=ANY(tokens) THEN 'local-homebrew-writes-reader/v1' END,
        'managed-scripts-reader/v2','managed-tap-trust-reader/v2',
        CASE WHEN 'upgrade-safety-reader/v1'=ANY(tokens) THEN 'upgrade-safety-reader/v1' END,
        CASE WHEN 'version-ceilings-enforcement/v1'=ANY(tokens) THEN 'version-ceilings-enforcement/v1' END,
        CASE WHEN 'version-locking-visibility/v1'=ANY(tokens) THEN 'version-locking-visibility/v1' END],NULL) THEN 'tap'
    WHEN tokens=array_remove(ARRAY[
        CASE WHEN 'managed-scripts-reader/v2'=ANY(tokens) THEN 'managed-scripts-reader/v2' END,
        CASE WHEN 'managed-tap-trust-reader/v1'=ANY(tokens) THEN 'managed-tap-trust-reader/v1' END,
        CASE WHEN 'upgrade-safety-reader/v1'=ANY(tokens) THEN 'upgrade-safety-reader/v1' END,
        CASE WHEN 'version-ceilings-enforcement/v1'=ANY(tokens) THEN 'version-ceilings-enforcement/v1' END],NULL)
      OR tokens=array_remove(ARRAY[
        CASE WHEN 'upgrade-safety-reader/v1'=ANY(tokens) THEN 'upgrade-safety-reader/v1' END,
        CASE WHEN 'version-ceilings-enforcement/v1'=ANY(tokens) THEN 'version-ceilings-enforcement/v1' END,
        'version-locking-visibility/v1'],NULL)
      OR tokens=array_remove(ARRAY['local-homebrew-writes-reader/v1',
        CASE WHEN 'managed-scripts-reader/v2'=ANY(tokens) THEN 'managed-scripts-reader/v2' END,
        CASE WHEN 'upgrade-safety-reader/v1'=ANY(tokens) THEN 'upgrade-safety-reader/v1' END,
        CASE WHEN 'version-ceilings-enforcement/v1'=ANY(tokens) THEN 'version-ceilings-enforcement/v1' END,
        CASE WHEN 'version-locking-visibility/v1'=ANY(tokens) THEN 'version-locking-visibility/v1' END],NULL) THEN 'ordinary'
    END
$$;

-- A temporary wait is neither a failed attempt nor a terminal disposition.
ALTER TABLE operation_targets ADD COLUMN offer_block_reason text
    CHECK (offer_block_reason IN ('missing-bottle', 'policy-unavailable'));
GRANT UPDATE (offer_block_reason) ON operation_targets TO brewmdm_app;

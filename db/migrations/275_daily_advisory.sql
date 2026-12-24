-- brewmdm-migration: 275
-- from-digest: 20bdab43336f446ae3acf152ce521ff319aa6168bb5331b7343c22c4abb702b2
-- to-digest: 2997f117d9163fd98be46695948e4d5f56071eeea146939f6974688993cb1d4f
-- Keep count for totals only. A NULL completeness marks the original count-only
-- shape, including legacy advisory rows. Never infer coverage for those days.
-- A missing sample is an observed gap at observed_at, not an unvisited day.
ALTER TABLE daily_fleet_trends
    ALTER COLUMN count DROP NOT NULL,
    ADD COLUMN completeness text,
    ADD COLUMN reported_count bigint,
    ADD CONSTRAINT daily_fleet_trends_advisory_evidence CHECK (
        CASE
            WHEN completeness IS NULL THEN count IS NOT NULL AND reported_count IS NULL
            WHEN metric <> 'vulnerabilities' OR dimension <> 'open' THEN false
            WHEN completeness = 'complete' THEN
                count IS NOT NULL AND reported_count IS NOT NULL AND count = reported_count
            WHEN completeness = 'partial' THEN
                count IS NULL AND reported_count IS NOT NULL AND reported_count >= 0
            WHEN completeness = 'missing' THEN count IS NULL AND reported_count IS NULL
            ELSE false
        END
    );

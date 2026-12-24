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

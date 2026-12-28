-- brewmdm-migration: 329
-- from-digest: 2b2e6a58bd0d9825dc4858c1f713acda8bad3c6cb4943deb6e418bb7da0e2478
-- to-digest: 3ff3566d3f790dcd6171cc0022f6371eeefd7b77b7eff64eddf858319f2e86d0
CREATE INDEX maintenance_run_age_idx ON public.maintenance_domain_runs (completed_at, run_id)
    WHERE completed_at IS NOT NULL;

-- Keep receipt expiry and history expiry in the scheduler's completion
-- transaction. A receipt left for a later batch still protects its run.
CREATE OR REPLACE FUNCTION public.prune_maintenance_receipts()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    cutoff timestamptz := clock_timestamp() - interval '2160 hours';
BEGIN
    DELETE FROM public.quota_maintenance_receipts WHERE run_id IN (
        SELECT q.run_id FROM public.quota_maintenance_receipts q
        WHERE q.completed_at < cutoff
          AND NOT EXISTS (SELECT FROM public.maintenance_domain_runs r WHERE r.run_id=q.run_id AND r.completed_at IS NULL)
          AND q.run_id IS DISTINCT FROM (SELECT run_id FROM public.maintenance_domain_runs
              WHERE domain='quota' AND completed_at IS NOT NULL ORDER BY scheduled_at DESC LIMIT 1)
        ORDER BY q.completed_at, q.run_id LIMIT 10000
    );
    DELETE FROM public.retention_maintenance_receipts WHERE run_id IN (
        SELECT m.run_id FROM public.retention_maintenance_receipts m
        WHERE m.completed_at < LEAST(cutoff,
            (SELECT min(scheduled_at) FROM public.maintenance_domain_runs WHERE domain='retention' AND completed_at IS NULL),
            (SELECT max(scheduled_at) FROM public.maintenance_domain_runs WHERE domain='retention' AND completed_at IS NOT NULL))
          AND NOT EXISTS (SELECT FROM public.maintenance_domain_runs r WHERE r.run_id=m.run_id AND r.completed_at IS NULL)
          AND m.run_id IS DISTINCT FROM (SELECT run_id FROM public.maintenance_domain_runs
              WHERE domain='transient' AND completed_at IS NOT NULL ORDER BY scheduled_at DESC LIMIT 1)
        ORDER BY m.completed_at, m.run_id LIMIT 10000
    );

    -- Health orders completions by schedule, but failures by failure time.
    -- Keep ties as the health query can read either one. An unfinished run
    -- never qualifies, whether it has a lease, a cursor or neither.
    DELETE FROM public.maintenance_domain_runs WHERE run_id IN (
        SELECT r.run_id FROM public.maintenance_domain_runs r
        WHERE r.completed_at < cutoff
          AND r.scheduled_at < (SELECT latest.scheduled_at FROM public.maintenance_domain_runs latest
              WHERE latest.domain=r.domain AND latest.completed_at IS NOT NULL
              ORDER BY latest.scheduled_at DESC LIMIT 1)
          AND (r.last_failure_class IS NULL OR r.last_failed_at < (
              SELECT failure.last_failed_at FROM public.maintenance_domain_runs failure
              WHERE failure.domain=r.domain AND failure.last_failure_class IS NOT NULL
              ORDER BY failure.last_failed_at DESC LIMIT 1))
          AND NOT EXISTS (SELECT FROM public.maintenance_domain_cursors c WHERE c.run_id=r.run_id)
          AND NOT EXISTS (SELECT FROM public.quota_maintenance_receipts q WHERE q.run_id=r.run_id)
          AND NOT EXISTS (SELECT FROM public.retention_maintenance_receipts m WHERE m.run_id=r.run_id)
          AND (r.domain <> 'external_device_metadata' OR NOT EXISTS (
              SELECT FROM public.external_device_metadata_sync_runs sync WHERE sync.id=r.run_id))
          -- Retention child receipts have derived IDs. Keep the parent and
          -- its owned policy snapshot while any possible child remains.
          AND (r.domain <> 'retention' OR NOT EXISTS (
              SELECT FROM public.retention_maintenance_receipts child
              WHERE child.completed_at BETWEEN r.scheduled_at AND r.completed_at))
        ORDER BY r.completed_at, r.run_id LIMIT 10000
    );
END
$$;

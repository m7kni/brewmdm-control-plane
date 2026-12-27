-- brewmdm-migration: 328
-- from-digest: da60c041a107ca18d8cde73ca1b75a08f3205ee71e60d56120630abf9ae342b9
-- to-digest: 2b2e6a58bd0d9825dc4858c1f713acda8bad3c6cb4943deb6e418bb7da0e2478
-- Keep both ends of a disagreement, even after it was resolved.
CREATE INDEX catalogue_baseline_activation_idx ON public.catalogue_availability_baseline_snapshots (activated_at, id) WHERE complete;
CREATE INDEX catalogue_disagreement_baseline_idx ON public.catalogue_availability_disagreement_events (baseline_snapshot_id);
CREATE INDEX catalogue_disagreement_successor_idx ON public.catalogue_availability_disagreement_events (superseded_by_baseline_snapshot_id) WHERE superseded_by_baseline_snapshot_id IS NOT NULL;

CREATE FUNCTION public.expired_availability_baselines(cutoff timestamptz)
RETURNS TABLE(id uuid) LANGUAGE sql STABLE AS $$
    SELECT s.id FROM public.catalogue_availability_baseline_snapshots s
    WHERE s.complete AND s.activated_at < cutoff
      AND s.id <> (SELECT newest.id FROM public.catalogue_availability_baseline_snapshots newest
                   WHERE newest.complete ORDER BY newest.activated_at DESC, newest.id DESC LIMIT 1)
      AND NOT EXISTS (SELECT FROM public.catalogue_availability_baseline_state WHERE current_snapshot_id=s.id)
      AND NOT EXISTS (SELECT FROM public.catalogue_availability_disagreement_events WHERE baseline_snapshot_id=s.id)
      AND NOT EXISTS (SELECT FROM public.catalogue_availability_disagreement_events WHERE superseded_by_baseline_snapshot_id=s.id)
    ORDER BY s.activated_at, s.id
$$;

-- Publication only activates a new snapshot. Drain obsolete lists in pages,
-- counting the header too, without giving the app DELETE on live lists.
CREATE FUNCTION public.prune_availability_baselines(cutoff timestamptz, budget integer)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    candidate uuid;
    removed bigint := 0;
    affected bigint;
BEGIN
    IF budget IS NULL OR budget <= 0 OR cutoff IS NULL THEN
        RAISE EXCEPTION 'invalid availability retention input';
    END IF;
    FOR candidate IN SELECT id FROM public.expired_availability_baselines(LEAST(cutoff, clock_timestamp() - interval '24 hours')) LIMIT budget LOOP
        DELETE FROM public.catalogue_availability_baseline_rows r WHERE r.snapshot_id=candidate AND r.ctid IN (
            SELECT b.ctid FROM public.catalogue_availability_baseline_rows b
            WHERE b.snapshot_id=candidate LIMIT (budget-removed)
        );
        GET DIAGNOSTICS affected = ROW_COUNT;
        removed := removed + affected;
        EXIT WHEN removed >= budget;
        DELETE FROM public.catalogue_availability_baseline_snapshots WHERE id=candidate;
        removed := removed + 1;
        EXIT WHEN removed >= budget;
    END LOOP;
    RETURN removed;
END
$$;

CREATE INDEX retention_receipt_age_idx ON public.retention_maintenance_receipts (completed_at, run_id);
CREATE INDEX quota_receipt_age_idx ON public.quota_maintenance_receipts (completed_at, run_id);
CREATE INDEX maintenance_unfinished_idx ON public.maintenance_domain_runs (domain, scheduled_at) WHERE completed_at IS NULL;

-- Quota and transient receipts use their scheduler run ID. Retention passes
-- derive child IDs, so protect the entire interval since the oldest run that
-- can replay them or whose receipts still drive health.
CREATE FUNCTION public.prune_maintenance_receipts()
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
END
$$;

REVOKE ALL ON FUNCTION public.expired_availability_baselines(timestamptz), public.prune_availability_baselines(timestamptz, integer), public.prune_maintenance_receipts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.expired_availability_baselines(timestamptz), public.prune_availability_baselines(timestamptz, integer), public.prune_maintenance_receipts() TO brewmdm_app;

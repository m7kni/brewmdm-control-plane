-- brewmdm-migration: 311
-- from-digest: 6b7667eae99a98ca9418f52ffb7523c9a645ef45d232a05b12f3a20cc9fa0516
-- to-digest: bfc7dd17f3d8f528c4a06fdc30bb9d33353517266b39cf673799dff0f025fbd3
-- Count the same current and retained version sightings on both sides of
-- an upgrade. Retirement changes the active population, not the first sighting.
-- Readers subtract inactive installations and filter device membership live.
CREATE TABLE public.patch_package_versions (
    kind text NOT NULL, tap_key text NOT NULL, token text NOT NULL, version text NOT NULL,
    devices bigint NOT NULL, outdated bigint NOT NULL, observed_at timestamptz, first_sightings bigint NOT NULL,
    PRIMARY KEY (kind,tap_key,token,version)
);
CREATE TABLE public.patch_outdated_devices (
    device_id uuid PRIMARY KEY,
    packages bigint NOT NULL
);
REVOKE ALL ON public.patch_package_versions, public.patch_outdated_devices FROM PUBLIC;
GRANT SELECT ON public.patch_package_versions, public.patch_outdated_devices TO brewmdm_app;

CREATE VIEW public.patch_version_sources WITH (security_invoker=true) AS
    SELECT p.kind,p.tap_key,p.token,coalesce(p.facts->>'currentVersion','') AS version,
           1 AS installed,coalesce((p.facts->>'outdated')::boolean,false) AS outdated,
           CASE WHEN coalesce(p.facts->>'currentVersion','')<>'' THEN o.accepted_at END AS observed_at
    FROM public.device_homebrew_inventory_current_packages p
    JOIN public.homebrew_inventory_observations o USING(device_id,observation_id)
    UNION ALL
    SELECT p.kind,p.tap_key,p.token,p.after_facts->>'currentVersion',0,false,o.accepted_at
    FROM public.device_homebrew_inventory_package_changes p
    JOIN public.homebrew_inventory_observations o ON (o.device_id,o.observation_id)=(p.device_id,p.after_observation_id)
    WHERE coalesce(p.after_facts->>'currentVersion','')<>'';

CREATE VIEW public.patch_version_counts WITH (security_invoker=true) AS
    SELECT kind,tap_key,token,version,sum(installed) AS devices,
           count(*) FILTER (WHERE outdated) AS outdated,min(observed_at) AS observed_at,
           count(*) FILTER (WHERE observed_at=earliest) AS first_sightings
    FROM (SELECT s.*,min(observed_at) OVER (PARTITION BY kind,tap_key,token,version) AS earliest
          FROM public.patch_version_sources s) AS ranked GROUP BY 1,2,3,4;
CREATE VIEW public.patch_device_counts WITH (security_invoker=true) AS
    SELECT device_id,count(*) AS packages FROM public.device_homebrew_inventory_current_packages
    WHERE (facts->>'outdated')::boolean GROUP BY 1;
GRANT SELECT ON public.patch_version_sources,public.patch_version_counts,public.patch_device_counts TO brewmdm_app;

-- One set of deltas per statement, including the separate insert and update
-- transition tables of an upsert. All SQL fragments are constants. Only an
-- old minimum that disappeared needs a second look at retained sightings.
CREATE FUNCTION public.maintain_patch_inventory() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    source_sql text;
    changes_sql text;
    affected public.patch_package_versions[];
    empty_devices uuid[];
BEGIN
    IF TG_TABLE_NAME='device_homebrew_inventory_current_packages' THEN
        source_sql := $current$
            SELECT p.device_id,p.kind,p.tap_key,p.token,coalesce(p.facts->>'currentVersion','') AS version,
                   1 AS installed,coalesce((p.facts->>'outdated')::boolean,false)::int AS outdated,
                   CASE WHEN coalesce(p.facts->>'currentVersion','')<>'' THEN o.accepted_at END AS observed_at
            FROM %I p JOIN public.homebrew_inventory_observations o USING(device_id,observation_id)
        $current$;
    ELSE
        source_sql := $history$
            SELECT p.device_id,p.kind,p.tap_key,p.token,p.after_facts->>'currentVersion' AS version,
                   0 AS installed,0 AS outdated,o.accepted_at AS observed_at
            FROM %I p JOIN public.homebrew_inventory_observations o
              ON (o.device_id,o.observation_id)=(p.device_id,p.after_observation_id)
            WHERE coalesce(p.after_facts->>'currentVersion','')<>''
        $history$;
    END IF;
    changes_sql := concat_ws(' UNION ALL ',
        CASE WHEN TG_OP<>'INSERT' THEN 'SELECT -1 AS sign,r.* FROM ('||format(source_sql,'patch_old')||') r' END,
        CASE WHEN TG_OP<>'DELETE' THEN 'SELECT 1 AS sign,r.* FROM ('||format(source_sql,'patch_new')||') r' END);
    EXECUTE 'WITH changes AS MATERIALIZED ('||changes_sql||$delta$),
        delta AS MATERIALIZED (
            SELECT kind,tap_key,token,version,sum(sign*installed) AS devices,sum(sign*outdated) AS outdated,
                   min(observed_at) AS observed_at,coalesce(sum(sign) FILTER (WHERE observed_at=earliest),0) AS sightings
            FROM (SELECT c.*,min(observed_at) OVER (PARTITION BY kind,tap_key,token,version) AS earliest
                  FROM changes c) AS ranked GROUP BY 1,2,3,4
        ), versions AS (
            INSERT INTO public.patch_package_versions AS v
            SELECT kind,tap_key,token,version,devices,outdated,observed_at,sightings FROM delta
            ORDER BY kind,tap_key,token,version
            ON CONFLICT (kind,tap_key,token,version) DO UPDATE
            SET devices=v.devices+excluded.devices,outdated=v.outdated+excluded.outdated,
                observed_at=least(v.observed_at,excluded.observed_at),
                first_sightings=CASE
                    WHEN v.observed_at IS NULL OR excluded.observed_at<v.observed_at THEN excluded.first_sightings
                    WHEN excluded.observed_at=v.observed_at THEN v.first_sightings+excluded.first_sightings
                    ELSE v.first_sightings END
            RETURNING v.*
        ), devices AS (
            INSERT INTO public.patch_outdated_devices AS d
            SELECT device_id,sum(sign*outdated) FROM changes
            GROUP BY device_id HAVING sum(sign*outdated)<>0 ORDER BY device_id
            ON CONFLICT (device_id) DO UPDATE SET packages=d.packages+excluded.packages
            RETURNING d.*
        )
        SELECT array_agg(v::public.patch_package_versions)
                 FILTER (WHERE (v.devices=0 AND v.observed_at IS NULL) OR (v.observed_at IS NOT NULL AND v.first_sightings<=0)),
               (SELECT array_agg(device_id) FROM devices WHERE packages=0)
        FROM versions v
    $delta$ INTO affected,empty_devices;
    IF empty_devices IS NOT NULL THEN
        DELETE FROM public.patch_outdated_devices WHERE device_id=ANY(empty_devices);
    END IF;
    IF affected IS NOT NULL THEN
        -- The upsert holds each key. This fresh statement sees the preceding
        -- writer's committed sightings after waiting for its row lock.
        -- Most of a retention batch loses its first sightings together.
        -- Walk one short, time-ordered prefix for all those keys before
        -- falling back to a full per-key lookup for sparse packages. Drop
        -- the last timestamp so a partial tie never becomes a count.
        WITH prefix AS MATERIALIZED (
            SELECT o.device_id,o.observation_id,o.accepted_at
            FROM public.homebrew_inventory_observations o
            WHERE o.accepted_at >= (SELECT min(k.observed_at) FROM unnest(affected) k)
              AND (EXISTS (SELECT FROM public.device_homebrew_inventory_package_changes c
                           WHERE (c.device_id,c.after_observation_id)=(o.device_id,o.observation_id))
                   OR EXISTS (SELECT FROM public.device_homebrew_inventory_current_packages p
                              WHERE (p.device_id,p.observation_id)=(o.device_id,o.observation_id)))
            ORDER BY o.accepted_at,o.device_id,o.observation_id LIMIT 256
        ), sightings AS (
            SELECT p.*,o.accepted_at
            FROM prefix o CROSS JOIN LATERAL (
                SELECT c.kind,c.tap_key,c.token,c.after_facts->>'currentVersion' AS version
                FROM public.device_homebrew_inventory_package_changes c
                WHERE (c.device_id,c.after_observation_id)=(o.device_id,o.observation_id)
                UNION ALL
                SELECT c.kind,c.tap_key,c.token,c.facts->>'currentVersion'
                FROM public.device_homebrew_inventory_current_packages c
                WHERE (c.device_id,c.observation_id)=(o.device_id,o.observation_id)
            ) p
            WHERE o.accepted_at < (SELECT max(accepted_at) FROM prefix)
        ), earliest AS (
            SELECT DISTINCT ON (kind,tap_key,token,version) kind,tap_key,token,version,accepted_at,count(*) AS n
            FROM sightings JOIN unnest(affected) k USING(kind,tap_key,token,version)
            WHERE version<>''
            GROUP BY kind,tap_key,token,version,accepted_at
            ORDER BY kind,tap_key,token,version,accepted_at
        )
        UPDATE public.patch_package_versions v SET observed_at=e.accepted_at,first_sightings=e.n
        FROM earliest e
        WHERE (v.kind,v.tap_key,v.token,v.version)=(e.kind,e.tap_key,e.token,e.version);
        UPDATE public.patch_package_versions v
        SET (observed_at,first_sightings)=(
            SELECT min(first_seen.observed_at),count(*) FROM (
                SELECT s.observed_at FROM public.patch_version_sources s
                WHERE (s.kind,s.tap_key,s.token,s.version)=(k.kind,k.tap_key,k.token,k.version)
                ORDER BY s.observed_at FETCH FIRST 1 ROW WITH TIES
            ) first_seen)
        FROM unnest(affected) k WHERE (v.kind,v.tap_key,v.token,v.version)=(k.kind,k.tap_key,k.token,k.version)
          AND k.version<>'' AND v.first_sightings<=0;
        DELETE FROM public.patch_package_versions v USING unnest(affected) k
        WHERE (v.kind,v.tap_key,v.token,v.version)=(k.kind,k.tap_key,k.token,k.version)
          AND v.devices=0 AND v.observed_at IS NULL;
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.maintain_patch_inventory() FROM PUBLIC;
CREATE TRIGGER patch_inventory_insert AFTER INSERT ON public.device_homebrew_inventory_current_packages
    REFERENCING NEW TABLE AS patch_new FOR EACH STATEMENT EXECUTE FUNCTION public.maintain_patch_inventory();
CREATE TRIGGER patch_inventory_update AFTER UPDATE ON public.device_homebrew_inventory_current_packages
    REFERENCING OLD TABLE AS patch_old NEW TABLE AS patch_new FOR EACH STATEMENT EXECUTE FUNCTION public.maintain_patch_inventory();
CREATE TRIGGER patch_inventory_delete AFTER DELETE ON public.device_homebrew_inventory_current_packages
    REFERENCING OLD TABLE AS patch_old FOR EACH STATEMENT EXECUTE FUNCTION public.maintain_patch_inventory();
CREATE TRIGGER patch_inventory_insert AFTER INSERT ON public.device_homebrew_inventory_package_changes
    REFERENCING NEW TABLE AS patch_new FOR EACH STATEMENT EXECUTE FUNCTION public.maintain_patch_inventory();
CREATE TRIGGER patch_inventory_update AFTER UPDATE ON public.device_homebrew_inventory_package_changes
    REFERENCING OLD TABLE AS patch_old NEW TABLE AS patch_new FOR EACH STATEMENT EXECUTE FUNCTION public.maintain_patch_inventory();
CREATE TRIGGER patch_inventory_delete AFTER DELETE ON public.device_homebrew_inventory_package_changes
    REFERENCING OLD TABLE AS patch_old FOR EACH STATEMENT EXECUTE FUNCTION public.maintain_patch_inventory();

-- Retention must acquire the same lock as an inventory upload and erasure
-- before deleting changes, never after taking a version count row.
CREATE FUNCTION public.patch_lock_history() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('brewmdm.catalogue.availability.reconciliation.v1',0));
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.patch_lock_history() FROM PUBLIC;
CREATE TRIGGER patch_lock_history BEFORE DELETE ON public.device_homebrew_inventory_package_changes
    FOR EACH STATEMENT EXECUTE FUNCTION public.patch_lock_history();

-- The source keeps episode evidence only. Device activity, names, risk
-- acceptance, reporting age and remediation clocks stay live at read time.
-- Sequence zero is the open episode, including a legacy assessment without
-- a retained detection. Positive sequences identify individual resolutions.
CREATE TABLE public.patch_resolution_evidence (
    transition_sequence bigint NOT NULL,
    device_id uuid NOT NULL, kind text NOT NULL, tap_key text NOT NULL, token text NOT NULL, advisory_id text NOT NULL,
    resolution_reason text, installed_versions jsonb, resolved_at timestamptz,
    detected_at timestamptz, detected_versions jsonb, first_detection_known boolean,
    recorded_grade text, current_grades text[], last_affected text[], fixed_versions text[], assessed text[], resolution_refresh_id uuid,
    PRIMARY KEY (transition_sequence,device_id,kind,tap_key,token,advisory_id)
);
CREATE INDEX patch_resolution_window ON public.patch_resolution_evidence (resolved_at,transition_sequence)
    WHERE transition_sequence>0;
REVOKE ALL ON public.patch_resolution_evidence FROM PUBLIC;
GRANT SELECT ON public.patch_resolution_evidence TO brewmdm_app;

CREATE INDEX patch_evidence_by_device ON public.patch_resolution_evidence(device_id)
    WHERE transition_sequence>=0;
CREATE INDEX patch_evidence_legacy ON public.patch_resolution_evidence(device_id)
    WHERE transition_sequence=0 AND detected_at IS NULL;
CREATE INDEX patch_findings_by_device ON public.advisory_findings(device_id,kind,tap_key,token,advisory_id,refresh_id);

-- A device owns its episode history. Cross-device contradictions use the
-- retained assessments for the same resolution refresh at report time.
CREATE FUNCTION public.patch_device_evidence(targets uuid[])
RETURNS SETOF public.patch_resolution_evidence LANGUAGE sql STABLE AS $$
WITH latest_transition AS (
    SELECT DISTINCT ON (device_id, kind, tap_key, token, advisory_id)
        device_id, kind, tap_key, token, advisory_id, transition_kind, occurred_at, installed_versions, severity, first_detection_known
    FROM public.advisory_finding_transitions
    WHERE targets IS NULL OR device_id=ANY(targets)
    ORDER BY device_id, kind, tap_key, token, advisory_id, transition_sequence DESC
), latest_available AS (
    SELECT id, transition_retention_protected
    FROM public.advisory_refreshes
    WHERE provider_state = 'available'
    ORDER BY completed_at DESC, id DESC LIMIT 1
), latest_affected AS (
    SELECT refresh.id FROM public.advisory_refreshes refresh
    WHERE EXISTS (SELECT 1 FROM public.advisory_findings reported WHERE reported.refresh_id = refresh.id)
    ORDER BY refresh.completed_at DESC, refresh.id DESC LIMIT 1
), latest_findings AS MATERIALIZED (
    SELECT finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id,
        array_agg(DISTINCT finding.severity ORDER BY finding.severity) AS values,
        array_agg(DISTINCT finding.installed_version ORDER BY finding.installed_version) AS versions
    FROM public.advisory_findings finding
    WHERE finding.refresh_id = (SELECT id FROM latest_affected)
      AND (targets IS NULL OR finding.device_id=ANY(targets))
    GROUP BY finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id
), open_findings AS (
    SELECT subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id,
        subject.occurred_at, subject.first_detection_known,
        COALESCE(to_jsonb(COALESCE(latest.versions, older.versions)), subject.installed_versions) AS versions,
        COALESCE(subject.severity, '') AS recorded_grade,
        COALESCE(latest.values, older.values, ARRAY[]::text[]) AS current_grades
    FROM latest_transition subject
    LEFT JOIN latest_findings latest ON (latest.device_id, latest.kind, latest.tap_key, latest.token, latest.advisory_id) = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
    LEFT JOIN LATERAL (
    SELECT array_agg(DISTINCT finding.severity ORDER BY finding.severity) AS values,
        array_agg(DISTINCT finding.installed_version ORDER BY finding.installed_version) AS versions
    FROM public.advisory_findings finding
    WHERE (finding.device_id, finding.kind, finding.tap_key, finding.token || '', finding.advisory_id || '') = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
      AND finding.refresh_id = CASE WHEN latest.device_id IS NULL THEN (
        SELECT candidate.refresh_id
        FROM public.advisory_findings candidate
        JOIN public.advisory_refreshes refresh ON refresh.id = candidate.refresh_id
        WHERE (candidate.device_id, candidate.kind, candidate.tap_key, candidate.token, candidate.advisory_id) = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
        ORDER BY refresh.completed_at DESC, refresh.id DESC
        LIMIT 1) END
    ) older ON true
    WHERE subject.transition_kind = 'detected'
    UNION ALL
    SELECT finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id,
        NULL::timestamptz, false,
        to_jsonb(array_agg(DISTINCT finding.installed_version ORDER BY finding.installed_version)),
        '', array_agg(DISTINCT finding.severity ORDER BY finding.severity)
    FROM latest_available refresh JOIN public.advisory_findings finding ON finding.refresh_id = refresh.id
    WHERE (targets IS NULL OR finding.device_id=ANY(targets)) AND NOT refresh.transition_retention_protected AND (
        SELECT transition.transition_kind FROM public.advisory_finding_transitions transition
        WHERE (transition.device_id, transition.kind, transition.tap_key, transition.token, transition.advisory_id)
            = (finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id)
        ORDER BY transition.transition_sequence DESC LIMIT 1
    ) IS DISTINCT FROM 'detected'
    GROUP BY finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id
)
SELECT 0::bigint AS transition_sequence,device_id,kind,tap_key,token,advisory_id,
    NULL::text AS resolution_reason,versions AS installed_versions,NULL::timestamptz AS resolved_at,
    occurred_at AS detected_at,NULL::jsonb AS detected_versions,first_detection_known,recorded_grade,current_grades,
    NULL::text[] AS last_affected,NULL::text[] AS fixed_versions,NULL::text[] AS assessed,NULL::uuid AS resolution_refresh_id
FROM open_findings
UNION ALL (
WITH available AS MATERIALIZED (
    SELECT id, completed_at, lag(id) OVER (ORDER BY completed_at, id) AS previous_id
    FROM public.advisory_refreshes
    WHERE provider_state = 'available'
)
SELECT subject.transition_sequence,subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id,
    subject.resolution_reason, subject.installed_versions, subject.occurred_at,
    detected.occurred_at, detected.installed_versions,detected.occurred_at IS NOT NULL, COALESCE(detected.severity, ''), COALESCE(current_severity.values, ARRAY[]::text[]),
    COALESCE(last_affected.versions, ARRAY[]::text[]), COALESCE(last_affected.fixed_versions, ARRAY[]::text[]),
    COALESCE(assessed.versions, ARRAY[]::text[]),
    subject.refresh_id
FROM public.advisory_finding_transitions subject
LEFT JOIN available ON available.id = subject.refresh_id
LEFT JOIN LATERAL (
    SELECT prior.transition_sequence, prior.transition_kind, prior.refresh_id, prior.occurred_at, prior.installed_versions, prior.severity, prior.first_detection_known
    FROM public.advisory_finding_transitions prior
    WHERE (prior.device_id, prior.kind, prior.tap_key, prior.token, prior.advisory_id) = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
      AND prior.transition_sequence < subject.transition_sequence
    ORDER BY prior.transition_sequence DESC
    LIMIT 1
) detected ON detected.transition_kind = 'detected' AND detected.first_detection_known
LEFT JOIN public.advisory_refreshes detection_refresh ON detection_refresh.id = detected.refresh_id
LEFT JOIN public.advisory_episode_gaps previous_gap
  ON (previous_gap.detected_transition_sequence, previous_gap.inconclusive_refresh_id) = (detected.transition_sequence, available.previous_id)
LEFT JOIN LATERAL (
    SELECT candidate.id FROM public.advisory_refreshes candidate
    WHERE previous_gap.inconclusive_refresh_id IS NOT NULL
      AND subject.resolution_reason = 'no_longer_reported'
      AND candidate.provider_state = 'available'
      AND (candidate.completed_at, candidate.id) < (available.completed_at, available.id)
      AND (candidate.completed_at, candidate.id) >= (detection_refresh.completed_at, detection_refresh.id)
      AND NOT EXISTS (
        SELECT 1 FROM public.advisory_episode_gaps gap
        WHERE (gap.detected_transition_sequence, gap.inconclusive_refresh_id) = (detected.transition_sequence, candidate.id)
      )
    ORDER BY candidate.completed_at DESC, candidate.id DESC
    LIMIT 1
) before_gaps ON true
LEFT JOIN public.advisory_refreshes affected_refresh
  ON affected_refresh.id = CASE WHEN previous_gap.inconclusive_refresh_id IS NULL THEN available.previous_id ELSE before_gaps.id END
  AND (affected_refresh.completed_at, affected_refresh.id) >= (detection_refresh.completed_at, detection_refresh.id)
LEFT JOIN LATERAL (
    SELECT array_agg(DISTINCT finding.installed_version ORDER BY finding.installed_version) AS versions,
        array_agg(DISTINCT COALESCE(finding.fixed_version, '') ORDER BY COALESCE(finding.fixed_version, '')) AS fixed_versions
    FROM public.advisory_findings finding
    WHERE finding.refresh_id = affected_refresh.id
      AND (finding.device_id, finding.kind, finding.tap_key, finding.token || '', finding.advisory_id || '') = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
) last_affected ON true
LEFT JOIN LATERAL (
    SELECT array_agg(DISTINCT assessment.installed_version ORDER BY assessment.installed_version) AS versions
    FROM public.advisory_package_assessments assessment
    WHERE (assessment.refresh_id, assessment.device_id, assessment.kind, assessment.tap_key, assessment.token) = (subject.refresh_id, subject.device_id, subject.kind, subject.tap_key, subject.token)
      AND assessment.assessment_state IN ('zero-findings', 'findings')
) assessed ON true
LEFT JOIN LATERAL (
    SELECT array_agg(DISTINCT finding.severity ORDER BY finding.severity) AS values,
        array_agg(DISTINCT finding.installed_version ORDER BY finding.installed_version) AS versions
    FROM public.advisory_findings finding
    WHERE (finding.device_id, finding.kind, finding.tap_key, finding.token || '', finding.advisory_id || '') = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
      AND finding.refresh_id = CASE WHEN detected.severity = ANY (ARRAY['critical','high','medium','low','unrated']) THEN NULL ELSE (
        SELECT candidate.refresh_id
        FROM public.advisory_findings candidate
        JOIN public.advisory_refreshes refresh ON refresh.id = candidate.refresh_id
        WHERE (candidate.device_id, candidate.kind, candidate.tap_key, candidate.token, candidate.advisory_id) = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
        ORDER BY refresh.completed_at DESC, refresh.id DESC
        LIMIT 1) END
) current_severity ON true
WHERE subject.transition_kind = 'resolved' AND (targets IS NULL OR subject.device_id=ANY(targets))
);
$$;
REVOKE ALL ON FUNCTION public.patch_device_evidence(uuid[]) FROM PUBLIC;
CREATE VIEW public.patch_expected_evidence WITH (security_invoker=true) AS
    SELECT * FROM public.patch_device_evidence(NULL);

-- The same comparison serves scoped writes and bounded repair. Always plan
-- against the actual device set: one erasure and a whole refresh differ.
CREATE FUNCTION public.patch_publish_evidence(batch_size integer, targets uuid[]) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $$
DECLARE
    changed bigint;
BEGIN
    MERGE INTO public.patch_resolution_evidence t USING (
        SELECT transition_sequence,device_id,kind,tap_key,token,advisory_id, s.resolution_reason,s.installed_versions,s.resolved_at,s.detected_at,s.detected_versions,s.first_detection_known,s.recorded_grade,s.current_grades,s.last_affected,s.fixed_versions,s.assessed,s.resolution_refresh_id, s.transition_sequence IS NULL AS gone
        FROM public.patch_device_evidence(targets) s
        FULL JOIN (SELECT * FROM public.patch_resolution_evidence
                   WHERE transition_sequence>=0 AND (targets IS NULL OR device_id=ANY(targets))) a USING(transition_sequence,device_id,kind,tap_key,token,advisory_id)
        WHERE transition_sequence>=0 AND ROW(s.transition_sequence,s.device_id,s.kind,s.tap_key,s.token,s.advisory_id,s.resolution_reason,s.installed_versions,s.resolved_at,s.detected_at,s.detected_versions,s.first_detection_known,s.recorded_grade,s.current_grades,s.last_affected,s.fixed_versions,s.assessed,s.resolution_refresh_id) IS DISTINCT FROM ROW(a.transition_sequence,a.device_id,a.kind,a.tap_key,a.token,a.advisory_id,a.resolution_reason,a.installed_versions,a.resolved_at,a.detected_at,a.detected_versions,a.first_detection_known,a.recorded_grade,a.current_grades,a.last_affected,a.fixed_versions,a.assessed,a.resolution_refresh_id)
        LIMIT batch_size
    ) d ON t.transition_sequence=d.transition_sequence AND t.device_id=d.device_id AND t.kind=d.kind AND t.tap_key=d.tap_key AND t.token=d.token AND t.advisory_id=d.advisory_id
    WHEN MATCHED AND d.gone THEN DELETE
    WHEN MATCHED THEN UPDATE SET resolution_reason=d.resolution_reason,installed_versions=d.installed_versions,resolved_at=d.resolved_at,detected_at=d.detected_at,detected_versions=d.detected_versions,first_detection_known=d.first_detection_known,recorded_grade=d.recorded_grade,current_grades=d.current_grades,last_affected=d.last_affected,fixed_versions=d.fixed_versions,assessed=d.assessed,resolution_refresh_id=d.resolution_refresh_id
    WHEN NOT MATCHED AND NOT d.gone THEN INSERT VALUES (d.transition_sequence,d.device_id,d.kind,d.tap_key,d.token,d.advisory_id,d.resolution_reason,d.installed_versions,d.resolved_at,d.detected_at,d.detected_versions,d.first_detection_known,d.recorded_grade,d.current_grades,d.last_affected,d.fixed_versions,d.assessed,d.resolution_refresh_id);
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed;
END;
$$;
REVOKE ALL ON FUNCTION public.patch_publish_evidence(integer,uuid[]) FROM PUBLIC;

-- Negative sequences are private to the writing transaction. Each statement
-- adds only the devices it changed. A single deferred event publishes the
-- final state after all the findings, assessments and transitions are present.
CREATE FUNCTION public.patch_commit_evidence() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    devices uuid[];
BEGIN
    SELECT array_agg(device_id ORDER BY device_id) INTO devices
    FROM public.patch_resolution_evidence
    WHERE transition_sequence=NEW.transition_sequence AND kind='device';
    IF devices IS NOT NULL THEN
        -- Only competing publishers for the same device need to wait. Take
        -- the keys in device order, after all source writes and FK checks.
        -- A new statement then sees the preceding writer's committed rows.
        INSERT INTO public.patch_resolution_evidence(transition_sequence,device_id,kind,tap_key,token,advisory_id)
        SELECT -1,id,'publishing','','','' FROM unnest(devices) id ORDER BY id;
        PERFORM public.patch_publish_evidence(NULL,devices);
        DELETE FROM public.patch_resolution_evidence WHERE transition_sequence=-1 AND device_id=ANY(devices);
    END IF;
    DELETE FROM public.patch_resolution_evidence WHERE transition_sequence=NEW.transition_sequence;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.patch_commit_evidence() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER patch_commit_evidence AFTER INSERT ON public.patch_resolution_evidence
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind='batch' AND NEW.transition_sequence < -1)
    EXECUTE FUNCTION public.patch_commit_evidence();

CREATE FUNCTION public.patch_schedule_evidence() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    marker bigint := -pg_current_xact_id()::text::bigint;
    affected text;
    sources text := 'SELECT * FROM patch_rows';
BEGIN
    IF NOT EXISTS (SELECT FROM patch_rows) THEN
        RETURN NULL;
    END IF;
    IF TG_OP='UPDATE' THEN
        sources := sources || ' UNION ALL SELECT * FROM patch_previous';
    END IF;
    -- These are fixed queries over statement transition tables. Include
    -- both sides of a move. Gap cascades also fire the transition trigger.
    IF TG_TABLE_NAME='advisory_episode_gaps' THEN
        affected := 'SELECT t.device_id FROM changed c JOIN public.advisory_finding_transitions t
                     ON t.transition_sequence=c.detected_transition_sequence';
    ELSIF TG_TABLE_NAME='advisory_package_assessments' THEN
        affected := 'SELECT t.device_id FROM changed c JOIN public.advisory_finding_transitions t
                     USING(refresh_id,device_id,kind,tap_key,token) WHERE t.transition_kind=''resolved''';
    ELSIF TG_TABLE_NAME='advisory_refreshes' THEN
        -- A backdated refresh can change the preceding available refresh
        -- for later resolutions. A new head also replaces legacy assessments
        -- without a transition. An empty, current refresh touches neither
        -- ordinary open episodes nor earlier resolutions.
        affected := $refresh$
            SELECT e.device_id FROM public.patch_resolution_evidence e
            WHERE e.transition_sequence=0 AND e.detected_at IS NULL
            UNION ALL
            SELECT f.device_id FROM public.advisory_findings f
            JOIN (SELECT id,transition_retention_protected FROM public.advisory_refreshes
                  WHERE provider_state='available' ORDER BY completed_at DESC,id DESC LIMIT 1) r
              ON r.id=f.refresh_id AND NOT r.transition_retention_protected
            UNION ALL
            SELECT f.device_id FROM public.advisory_findings f JOIN changed c ON c.id=f.refresh_id
            UNION ALL
            SELECT t.device_id FROM public.advisory_refreshes r
            JOIN public.advisory_finding_transitions t ON t.refresh_id=r.id AND t.transition_kind='resolved'
            WHERE r.completed_at >= (SELECT min(completed_at) FROM changed)
        $refresh$;
    ELSE
        affected := 'SELECT device_id FROM changed';
    END IF;
    EXECUTE 'WITH changed AS (' || sources || '),
        affected AS (' || affected || ')
        INSERT INTO public.patch_resolution_evidence(transition_sequence,device_id,kind,tap_key,token,advisory_id)
        SELECT DISTINCT $1,device_id,''device'','''','''','''' FROM affected ON CONFLICT DO NOTHING'
        USING marker;
    IF EXISTS (SELECT FROM public.patch_resolution_evidence WHERE transition_sequence=marker AND kind='device') THEN
        INSERT INTO public.patch_resolution_evidence(transition_sequence,device_id,kind,tap_key,token,advisory_id)
        VALUES(marker,'00000000-0000-0000-0000-000000000000','batch','','','') ON CONFLICT DO NOTHING;
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.patch_schedule_evidence() FROM PUBLIC;
CREATE TRIGGER patch_evidence_insert AFTER INSERT ON public.advisory_refreshes
    REFERENCING NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_delete AFTER DELETE ON public.advisory_refreshes
    REFERENCING OLD TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_update AFTER UPDATE ON public.advisory_refreshes
    REFERENCING OLD TABLE AS patch_previous NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_insert AFTER INSERT ON public.advisory_finding_transitions
    REFERENCING NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_delete AFTER DELETE ON public.advisory_finding_transitions
    REFERENCING OLD TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_update AFTER UPDATE ON public.advisory_finding_transitions
    REFERENCING OLD TABLE AS patch_previous NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_insert AFTER INSERT ON public.advisory_episode_gaps
    REFERENCING NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_delete AFTER DELETE ON public.advisory_episode_gaps
    REFERENCING OLD TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_update AFTER UPDATE ON public.advisory_episode_gaps
    REFERENCING OLD TABLE AS patch_previous NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_insert AFTER INSERT ON public.advisory_package_assessments
    REFERENCING NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_delete AFTER DELETE ON public.advisory_package_assessments
    REFERENCING OLD TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_update AFTER UPDATE ON public.advisory_package_assessments
    REFERENCING OLD TABLE AS patch_previous NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_insert AFTER INSERT ON public.advisory_findings
    REFERENCING NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_delete AFTER DELETE ON public.advisory_findings
    REFERENCING OLD TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();
CREATE TRIGGER patch_evidence_update AFTER UPDATE ON public.advisory_findings
    REFERENCING OLD TABLE AS patch_previous NEW TABLE AS patch_rows FOR EACH STATEMENT EXECUTE FUNCTION public.patch_schedule_evidence();

-- Repair compares with the same authoritative queries as the backfill.
-- Repeatable read prevents a concurrent writer's newer row from being
-- overwritten after detection. A serialization conflict retries next tick.
CREATE FUNCTION public.repair_patch_rollups(batch_size integer) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    version_rows bigint;
    device_rows bigint;
BEGIN
    IF batch_size IS NULL OR batch_size<=0 OR current_setting('transaction_isolation') NOT IN ('repeatable read','serializable') THEN
        RAISE EXCEPTION 'bounded patch repair requires a stable snapshot';
    END IF;
    MERGE INTO public.patch_package_versions t USING (
        SELECT kind,tap_key,token,version, s.devices,s.outdated,s.observed_at,s.first_sightings,s.kind IS NULL AS gone
        FROM public.patch_version_counts s FULL JOIN public.patch_package_versions a USING(kind,tap_key,token,version)
        WHERE ROW(s.kind,s.tap_key,s.token,s.version,s.devices,s.outdated,s.observed_at,s.first_sightings) IS DISTINCT FROM ROW(a.kind,a.tap_key,a.token,a.version,a.devices,a.outdated,a.observed_at,a.first_sightings)
        LIMIT batch_size
    ) d ON t.kind=d.kind AND t.tap_key=d.tap_key AND t.token=d.token AND t.version=d.version
    WHEN MATCHED AND d.gone THEN DELETE
    WHEN MATCHED THEN UPDATE SET devices=d.devices,outdated=d.outdated,observed_at=d.observed_at,first_sightings=d.first_sightings
    WHEN NOT MATCHED AND NOT d.gone THEN INSERT VALUES (d.kind,d.tap_key,d.token,d.version,d.devices,d.outdated,d.observed_at,d.first_sightings);
    GET DIAGNOSTICS version_rows = ROW_COUNT;
    MERGE INTO public.patch_outdated_devices t USING (
        SELECT device_id, s.packages, s.device_id IS NULL AS gone
        FROM public.patch_device_counts s FULL JOIN public.patch_outdated_devices a USING(device_id)
        WHERE ROW(s.device_id,s.packages) IS DISTINCT FROM ROW(a.device_id,a.packages)
        LIMIT batch_size
    ) d ON t.device_id=d.device_id
    WHEN MATCHED AND d.gone THEN DELETE
    WHEN MATCHED THEN UPDATE SET packages=d.packages
    WHEN NOT MATCHED AND NOT d.gone THEN INSERT VALUES (d.device_id,d.packages);
    GET DIAGNOSTICS device_rows = ROW_COUNT;
    RETURN version_rows+device_rows+public.patch_publish_evidence(batch_size,NULL);
END;
$$;
REVOKE ALL ON FUNCTION public.repair_patch_rollups(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.repair_patch_rollups(integer) TO brewmdm_app;

-- Group coverage crosses from the agent to MDM only on a verified link.
CREATE OR REPLACE FUNCTION public.app_config_still_covered(subject uuid, bundle text) RETURNS boolean
LANGUAGE sql SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.mdm_app_config_assignments a
        LEFT JOIN public.device_groups g ON g.id=a.group_id
        WHERE a.bundle_identifier=bundle AND a.removed_at IS NULL AND (a.enrolment_id=subject
            OR EXISTS (SELECT 1 FROM public.device_group_enrolment_memberships m
                WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.enrolment_id=subject)
            OR EXISTS (SELECT 1 FROM public.device_group_memberships m
                JOIN public.mdm_agent_device_correlations c ON c.agent_device_id=m.endpoint_id AND c.status='verified'
                JOIN public.mdm_enrolments e ON e.device_channel_id=c.device_channel_id
                WHERE m.group_id=g.id AND m.revision=g.current_revision AND e.id=subject)))
$$;
REVOKE ALL ON FUNCTION public.app_config_still_covered(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.app_config_still_covered(uuid,text) TO brewmdm_app;

-- A revision admitted before short versions were stored may acquire its
-- missing value independently of approval. No other field may move with it.
GRANT UPDATE (target_short_version) ON public.mdm_package_catalogue_revisions TO brewmdm_app;

CREATE OR REPLACE FUNCTION public.mdm_package_catalogue_revisions_approve_once() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.target_short_version IS DISTINCT FROM OLD.target_short_version THEN
        IF OLD.target_short_version IS NOT NULL OR NEW.target_short_version IS NULL
            OR OLD.retired_at IS NOT NULL OR OLD.definition_files IS NOT NULL
            OR (to_jsonb(NEW) - 'target_short_version') IS DISTINCT FROM (to_jsonb(OLD) - 'target_short_version')
            OR NOT EXISTS (SELECT 1 FROM public.mdm_package_catalogue_items
                WHERE id=OLD.item_id AND retired_at IS NULL AND delivery_route<>'definitions' FOR SHARE) THEN
            RAISE EXCEPTION 'a live app revision may fill its missing short version once' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.retired_at IS DISTINCT FROM OLD.retired_at THEN
        IF OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL
            OR (to_jsonb(NEW) - 'retired_at') IS DISTINCT FROM (to_jsonb(OLD) - 'retired_at')
            OR EXISTS (SELECT 1 FROM public.mdm_package_catalogue_items WHERE id=OLD.item_id AND active_revision_id=OLD.id) THEN
            RAISE EXCEPTION 'package catalogue revision retirement must preserve history and clear its active pointer' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF OLD.approved_at IS NOT NULL OR NEW.approved_at IS NULL OR OLD.retired_at IS NOT NULL
        OR EXISTS (SELECT 1 FROM public.mdm_package_catalogue_items WHERE id=OLD.item_id AND retired_at IS NOT NULL) THEN
        RAISE EXCEPTION 'package catalogue revision approval is recorded once on a live revision' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- Existing installations, retained changes and transition history predate
-- the triggers. Keep their original timestamps and assessment versions.
INSERT INTO public.patch_package_versions SELECT * FROM public.patch_version_counts;
INSERT INTO public.patch_outdated_devices SELECT * FROM public.patch_device_counts;
INSERT INTO public.patch_resolution_evidence SELECT * FROM public.patch_expected_evidence;

-- The caller supplies the full roster for each revision. First compute
-- the departures as a set, even when the planner has no row estimate for
-- this group. Only open spans from an earlier revision can be closed.
CREATE OR REPLACE FUNCTION public.end_device_group_memberships(p_group uuid, p_revision bigint, p_endpoints uuid[], p_enrolments uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF p_revision IS DISTINCT FROM (SELECT max(revision) FROM public.device_group_revisions WHERE group_id = p_group) THEN
        RAISE EXCEPTION 'only the newest revision of a group may end a membership' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    UPDATE public.device_group_membership_spans AS span SET removed_revision = p_revision
    WHERE span.group_id = p_group AND span.removed_revision = 9223372036854775807 AND span.added_revision < p_revision
      AND span.endpoint_id = ANY(ARRAY(
          SELECT endpoint_id FROM public.device_group_membership_spans
          WHERE group_id = p_group AND removed_revision = 9223372036854775807
          EXCEPT SELECT unnest(p_endpoints)
      ));
    UPDATE public.device_group_enrolment_membership_spans AS span SET removed_revision = p_revision
    WHERE span.group_id = p_group AND span.removed_revision = 9223372036854775807 AND span.added_revision < p_revision
      AND span.enrolment_id = ANY(ARRAY(
          SELECT enrolment_id FROM public.device_group_enrolment_membership_spans
          WHERE group_id = p_group AND removed_revision = 9223372036854775807
          EXCEPT SELECT unnest(p_enrolments)
      ));
END;
$$;

-- An assignment proposal records its assignment as the subject. The event
-- before publishing and the one with the pull request share a proposal ID.
INSERT INTO public.audit_event_types (event_type) VALUES ('fleet-config.assignment.proposal');

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_assignment_proposal_check CHECK (
    CASE WHEN event_type <> 'fleet-config.assignment.proposal' THEN true
    ELSE (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND data->'schemaVersion' = '1'::jsonb
        AND data - ARRAY['schemaVersion','kind','proposalId','target','baseCommit','pullRequest'] = '{}'::jsonb
        AND data->>'kind' IN ('PackageAssignment','AppStoreAssignment')
        AND jsonb_typeof(data->'proposalId') = 'string'
        AND data->>'proposalId' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        AND jsonb_typeof(data->'baseCommit') = 'string'
        AND data->>'baseCommit' ~ '^[0-9a-f]{40}$'
        AND data->>'target' IN ('base','preprod','prod')
        AND (NOT data ? 'pullRequest' OR (
            jsonb_typeof(data->'pullRequest') = 'number'
            AND data->>'pullRequest' ~ '^[1-9][0-9]*$'))
    ) IS TRUE END
) NOT VALID;
ALTER TABLE public.audit_events VALIDATE CONSTRAINT audit_events_assignment_proposal_check;

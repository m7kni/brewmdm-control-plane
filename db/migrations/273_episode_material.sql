-- brewmdm-migration: 273
-- from-digest: 5ab265d5701fe6fde8fcb9862e36d80ec3e843964f00534ef75ae77c3cf5d101
-- to-digest: e1e53746f36216100e6ba6f5884a5f74ee33bdbc099c767dc92f116b73bf6308
-- The Settings reader and command guard still reject every DDM conflict.
-- A conflict alone (including status or sticky ownership) is not a grant.
-- PublishManagedAppTx uses the operator origin with a reserved install ID.
CREATE FUNCTION public.mdm_app_config_ddm_material(
    target_intent uuid, subject uuid, generation uuid, bundle text,
    selected_revision bigint, selected_install uuid, app_revision uuid)
RETURNS TABLE (dek_generation integer, aad_version smallint, nonce bytea, ciphertext bytea, tag bytea)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    WITH current_groups AS (
        SELECT m.group_id FROM public.device_group_enrolment_memberships m
        JOIN public.device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
        WHERE m.enrolment_id=subject
        UNION
        SELECT m.group_id FROM public.device_group_memberships m
        JOIN public.device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
        JOIN public.managed_endpoints ep ON ep.id=m.endpoint_id AND ep.status='active'
        JOIN public.mdm_agent_device_correlations c ON c.agent_device_id=ep.id AND c.status='verified'
        JOIN public.mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.id=subject
        WHERE NOT EXISTS (SELECT FROM public.mdm_agent_device_correlations other
            WHERE other.id<>c.id AND other.status IN ('verified','high')
              AND (other.agent_device_id=ep.id OR other.device_channel_id=e.device_channel_id))
    )
    SELECT r.dek_generation,r.aad_version,r.nonce,r.ciphertext,r.tag
    FROM public.mdm_app_config_targets t
    JOIN public.mdm_app_config_revisions r ON r.bundle_identifier=t.bundle_identifier AND r.revision=t.desired_revision
    JOIN public.mdm_enrolments e ON e.id=t.enrolment_id AND e.enabled AND NOT e.checked_out
        AND e.enrolment_type='device' AND e.user_channel_id IS NULL
    JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=t.authentication_generation
    JOIN public.mdm_enrolment_declarative_state ddm ON ddm.enrolment_id=e.id
    JOIN public.mdm_apps_books_installs i ON i.id=selected_install AND i.enrolment_id=e.id
        AND i.retired_at IS NULL AND i.serial_number=d.serial_number
    JOIN public.mdm_apps_books_asset_bundles b ON b.adam_id=i.adam_id AND lower(b.bundle_identifier)=lower(t.bundle_identifier)
    JOIN public.mdm_declarations cfg ON cfg.id=i.declaration_id AND cfg.origin='operator' AND cfg.archived_at IS NULL
        AND cfg.identifier='app.brewmdm.managed-app.'||i.id::text
        AND cfg.declaration_class='configuration' AND cfg.declaration_type='com.apple.configuration.app.managed'
    JOIN public.mdm_declaration_revisions cr ON cr.id=cfg.current_revision_id AND cr.id=app_revision
        AND cr.payload->'AppStoreID'=to_jsonb(i.adam_id)
        AND NOT (cr.payload ?| ARRAY['BundleID','ManifestURL','AppComposedIdentifier'])
        AND cr.payload#>>'{InstallBehavior,Install}'=i.install_mode
        AND cr.payload#>>'{InstallBehavior,License,Assignment}'='Device'
    JOIN public.mdm_declarations act ON act.identifier=cfg.identifier||'.activation' AND act.origin='operator' AND act.archived_at IS NULL
        AND act.declaration_class='activation' AND act.declaration_type='com.apple.activation.simple'
    JOIN public.mdm_declaration_revisions ar ON ar.id=act.current_revision_id
        AND ar.payload=jsonb_build_object('StandardConfigurations',jsonb_build_array(cfg.identifier))
    JOIN public.mdm_declaration_assignments ca ON ca.declaration_id=cfg.id AND ca.enrolment_id=e.id AND ca.cohort_workload_id IS NULL
    JOIN public.mdm_declaration_assignments aa ON aa.declaration_id=act.id AND aa.enrolment_id=e.id AND aa.cohort_workload_id IS NULL
    WHERE t.intent_id=target_intent AND t.ddm_conflict AND t.enrolment_id=subject
      AND t.authentication_generation=generation AND generation<>'00000000-0000-0000-0000-000000000000'::uuid
      AND t.bundle_identifier=bundle AND t.desired_revision=selected_revision
      AND NOT EXISTS (SELECT FROM public.mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
      AND NOT EXISTS (SELECT FROM public.mdm_devices other JOIN public.mdm_enrolments active USING (device_channel_id)
          WHERE other.serial_number=d.serial_number AND other.device_channel_id<>d.device_channel_id
            AND active.enabled AND NOT active.checked_out AND active.enrolment_type='device' AND active.user_channel_id IS NULL)
      AND NOT EXISTS (SELECT FROM public.mdm_app_config_commands cmd WHERE cmd.intent_id=t.intent_id)
      AND NOT EXISTS (SELECT FROM public.mdm_app_config_revisions newer
          WHERE newer.bundle_identifier=t.bundle_identifier AND newer.revision>r.revision)
      AND EXISTS (SELECT FROM public.mdm_app_config_assignments a WHERE a.bundle_identifier=t.bundle_identifier
          AND a.removed_at IS NULL AND (a.enrolment_id=e.id OR a.group_id IN (SELECT group_id FROM current_groups)))
      AND NOT EXISTS (SELECT FROM public.mdm_declaration_assignments other
          WHERE other.declaration_id IN (cfg.id,act.id) AND other.enrolment_id<>e.id)
      AND NOT EXISTS (SELECT FROM public.mdm_apps_books_installs other
          JOIN public.mdm_apps_books_asset_bundles ob ON ob.adam_id=other.adam_id
          WHERE other.enrolment_id=e.id AND other.retired_at IS NULL AND other.id<>i.id
            AND lower(ob.bundle_identifier)=lower(b.bundle_identifier))
      -- Recheck effective install mode even before the install producer retires a stale row.
      AND lower(i.install_mode)=(
          SELECT CASE bool_or(src.install_mode='required') WHEN true THEN 'required' WHEN false THEN 'optional' END
          FROM (
              SELECT a.install_mode FROM public.mdm_apps_books_enrolment_assignments a
              WHERE (a.unit_id,a.adam_id,a.pricing_param)=(i.unit_id,i.adam_id,i.pricing_param)
                AND a.removed_at IS NULL AND a.enrolment_id=e.id
              UNION ALL
              SELECT a.install_mode FROM public.mdm_apps_books_group_assignments a
              WHERE (a.unit_id,a.adam_id,a.pricing_param)=(i.unit_id,i.adam_id,i.pricing_param)
                AND a.removed_at IS NULL AND a.group_id IN (SELECT group_id FROM current_groups)
          ) src
      )
$$;
REVOKE ALL ON FUNCTION public.mdm_app_config_ddm_material(uuid,uuid,uuid,text,bigint,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mdm_app_config_ddm_material(uuid,uuid,uuid,text,bigint,uuid,uuid) TO brewmdm_app;

-- Only a new refresh can attest a gap. The database stamps the inserting
-- transaction; an UPDATE cannot make an old refresh current, even if the
-- caller supplies the transaction ID. Pre-existing rows stay unmarked.
ALTER TABLE public.advisory_refreshes ADD COLUMN episode_insert_xid xid8;
CREATE FUNCTION public.stamp_episode_refresh() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    NEW.episode_insert_xid := CASE WHEN TG_OP='INSERT' THEN pg_current_xact_id() END;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.stamp_episode_refresh() FROM PUBLIC;
CREATE TRIGGER stamp_episode_refresh BEFORE INSERT OR UPDATE ON public.advisory_refreshes
    FOR EACH ROW EXECUTE FUNCTION public.stamp_episode_refresh();

-- The existing assessment state covers both outages and incomplete answers.
-- Only the provider adapter can tell them apart. It must opt in on the
-- original assessment insert. An edited row cannot supply this evidence.
ALTER TABLE public.advisory_package_assessments ADD COLUMN answer_incomplete boolean NOT NULL DEFAULT false;
CREATE FUNCTION public.invalidate_edited_answer() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    NEW.answer_incomplete := false;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.invalidate_edited_answer() FROM PUBLIC;
CREATE TRIGGER invalidate_edited_answer BEFORE UPDATE ON public.advisory_package_assessments
    FOR EACH ROW WHEN (NEW.answer_incomplete) EXECUTE FUNCTION public.invalidate_edited_answer();

-- A refresh can keep an existing episode open without reporting its finding.
-- Never turn this into another detection or pin the underlying assessment.
CREATE TABLE public.advisory_episode_gaps (
    detected_transition_sequence bigint NOT NULL REFERENCES public.advisory_finding_transitions(transition_sequence) ON DELETE CASCADE,
    inconclusive_refresh_id uuid NOT NULL,
    completed_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (detected_transition_sequence,inconclusive_refresh_id)
);
CREATE INDEX advisory_episode_gaps_expiry ON public.advisory_episode_gaps(recorded_at,detected_transition_sequence,inconclusive_refresh_id);
REVOKE ALL ON public.advisory_episode_gaps FROM PUBLIC, brewmdm_app;
GRANT SELECT ON public.advisory_episode_gaps TO brewmdm_app;

-- Only the refresh writer knows whether the provider explicitly marked this
-- package incomplete. It attests that fact after storing all findings, in the
-- refresh transaction. Never infer a gap from pruned or historical data.
CREATE FUNCTION public.advisory_record_episode_gap(detection bigint, refresh uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    WITH recorded AS (
        INSERT INTO public.advisory_episode_gaps(detected_transition_sequence,inconclusive_refresh_id,completed_at)
        SELECT t.transition_sequence,r.id,r.completed_at
        FROM public.advisory_finding_transitions t
        JOIN public.advisory_refreshes r ON r.id=refresh AND r.provider_state='available'
          AND r.episode_insert_xid=pg_current_xact_id() AND r.id<>t.refresh_id AND r.completed_at>=t.occurred_at
        WHERE t.transition_sequence=detection AND t.transition_kind='detected'
          AND NOT EXISTS (SELECT FROM public.advisory_finding_transitions later
              WHERE (later.device_id,later.kind,later.tap_key,later.token,later.advisory_id)=
                    (t.device_id,t.kind,t.tap_key,t.token,t.advisory_id)
                AND later.transition_sequence>t.transition_sequence)
          AND EXISTS (SELECT FROM public.advisory_package_assessments a
              WHERE (a.refresh_id,a.device_id,a.kind,a.tap_key,a.token)=(r.id,t.device_id,t.kind,t.tap_key,t.token)
                AND a.assessment_state='provider-unavailable' AND a.answer_incomplete)
          AND NOT EXISTS (SELECT FROM public.advisory_findings f
              WHERE (f.refresh_id,f.device_id,f.kind,f.tap_key,f.token,f.advisory_id)=
                    (r.id,t.device_id,t.kind,t.tap_key,t.token,t.advisory_id))
        ON CONFLICT DO NOTHING RETURNING 1
    ) SELECT EXISTS(SELECT FROM recorded)
$$;
REVOKE ALL ON FUNCTION public.advisory_record_episode_gap(bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.advisory_record_episode_gap(bigint,uuid) TO brewmdm_app;

-- Keep the transition sweep's batch, return value and open-episode rule.
-- Independently expire one bounded batch of gaps for long-running episodes.
CREATE OR REPLACE FUNCTION public.sweep_advisory_finding_transitions(cutoff timestamptz, batch_size bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    affected bigint;
    locked_sequences bigint[];
BEGIN
    IF cutoff IS NULL OR batch_size IS NULL OR batch_size <= 0 THEN
        RAISE EXCEPTION 'invalid transition retention sweep input';
    END IF;
    -- The caller can narrow the window, never advance it. Missing policy or
    -- zero days disables expiry. Use UTC elapsed days from the database's
    -- receipt time, not the caller's refresh timestamp or session time zone.
    WITH expired AS (
        SELECT g.detected_transition_sequence,g.inconclusive_refresh_id
        FROM public.advisory_episode_gaps g
        JOIN public.advisory_finding_transition_retention policy ON policy.id AND policy.retention_days>0
        WHERE g.recorded_at < cutoff
          AND extract(epoch FROM statement_timestamp()-g.recorded_at) > policy.retention_days::numeric * 86400
        ORDER BY g.recorded_at,g.detected_transition_sequence,g.inconclusive_refresh_id
        LIMIT batch_size FOR UPDATE OF g SKIP LOCKED
    )
    DELETE FROM public.advisory_episode_gaps g USING expired x
    WHERE (g.detected_transition_sequence,g.inconclusive_refresh_id)=(x.detected_transition_sequence,x.inconclusive_refresh_id);

    -- Do not let a caller cascade through a closed detection to remove a
    -- live gap. Lock the parents, then recheck after any concurrent FK insert.
    WITH candidates AS (
        SELECT subject.transition_sequence
        FROM public.advisory_finding_transitions subject
        WHERE subject.occurred_at < cutoff
          AND NOT EXISTS (SELECT FROM public.advisory_episode_gaps g
              WHERE g.detected_transition_sequence=subject.transition_sequence)
          AND NOT EXISTS (
              SELECT 1 FROM public.advisory_finding_transitions earlier
              WHERE (earlier.device_id, earlier.kind, earlier.tap_key, earlier.token, earlier.advisory_id)
                  = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
                AND earlier.transition_sequence < subject.transition_sequence
          )
          AND (subject.transition_kind = 'resolved' OR EXISTS (
              SELECT 1 FROM public.advisory_finding_transitions later
              WHERE (later.device_id, later.kind, later.tap_key, later.token, later.advisory_id)
                  = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
                AND later.transition_sequence > subject.transition_sequence
          ))
        ORDER BY subject.occurred_at, subject.transition_sequence
        LIMIT batch_size
        FOR UPDATE OF subject SKIP LOCKED
    ) SELECT array_agg(transition_sequence) INTO locked_sequences FROM candidates;
    DELETE FROM public.advisory_finding_transitions transition
    WHERE transition.transition_sequence=ANY(locked_sequences)
      AND NOT EXISTS (SELECT FROM public.advisory_episode_gaps g
          WHERE g.detected_transition_sequence=transition.transition_sequence);
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected;
END;
$$;
-- The existing explicit application grant survives CREATE OR REPLACE.
REVOKE EXECUTE ON FUNCTION public.sweep_advisory_finding_transitions(timestamptz,bigint) FROM PUBLIC;

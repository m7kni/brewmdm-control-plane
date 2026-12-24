-- #4321: bind a licensed Self Service request to its exact assignment, Mac,
-- authentication generation and install.

-- A local user's request for an App Store app that a group assignment makes
-- optional. The assignment is the offer. While the request is open, that
-- assignment counts as required on this Mac, so the Apps and Books producer
-- stays the only delivery owner. closed_at records the end of the request.
CREATE TABLE public.mdm_licensed_self_service_requests (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    unit_id uuid NOT NULL REFERENCES public.mdm_apps_books_units (id),
    adam_id text NOT NULL CHECK (adam_id <> ''),
    pricing_param text NOT NULL CHECK (pricing_param <> ''),
    group_assignment_id uuid NOT NULL REFERENCES public.mdm_apps_books_group_assignments (id) ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments (id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    requester_local_uid bigint NOT NULL CHECK (requester_local_uid > 0),
    requester_audit_session_id bigint NOT NULL CHECK (requester_audit_session_id >= 0),
    requested_at timestamptz NOT NULL CHECK (isfinite(requested_at)),
    closed_at timestamptz CHECK (closed_at IS NULL OR (isfinite(closed_at) AND closed_at >= requested_at))
);
CREATE UNIQUE INDEX mdm_licensed_self_service_requests_open_key
    ON public.mdm_licensed_self_service_requests (enrolment_id, unit_id, adam_id, pricing_param) WHERE closed_at IS NULL;
CREATE INDEX mdm_licensed_self_service_requests_assignment_idx
    ON public.mdm_licensed_self_service_requests (group_assignment_id, enrolment_id) WHERE closed_at IS NULL;
CREATE INDEX mdm_licensed_self_service_requests_reader_idx
    ON public.mdm_licensed_self_service_requests (device_id, requester_local_uid, requested_at DESC, id DESC);

-- The request must name the assignment's own asset. An Owner's edit replaces the
-- assignment row, so an open request may follow it, but only to the same asset
-- and group while it stays optional. Everything else is fixed.
CREATE FUNCTION public.mdm_licensed_self_service_requests_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM public.mdm_apps_books_group_assignments a WHERE a.id = NEW.group_assignment_id
        AND (a.unit_id, a.adam_id, a.pricing_param) = (NEW.unit_id, NEW.adam_id, NEW.pricing_param)) THEN
        RAISE EXCEPTION 'licensed request names another asset' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        RETURN NEW;
    END IF;
    IF OLD.closed_at IS NOT NULL THEN
        RAISE EXCEPTION 'licensed request is closed' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.group_assignment_id <> OLD.group_assignment_id AND NOT EXISTS (
        SELECT FROM public.mdm_apps_books_group_assignments was
        JOIN public.mdm_apps_books_group_assignments now ON now.group_id = was.group_id
        WHERE was.id = OLD.group_assignment_id AND now.id = NEW.group_assignment_id
          AND was.install_mode = 'optional' AND was.removed_at IS NOT NULL
          AND now.install_mode = 'optional' AND now.removed_at IS NULL) THEN
        RAISE EXCEPTION 'licensed request may only follow its replaced assignment' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.mdm_licensed_self_service_requests_guard() FROM PUBLIC;
CREATE TRIGGER mdm_licensed_self_service_requests_guard BEFORE INSERT OR UPDATE ON public.mdm_licensed_self_service_requests
    FOR EACH ROW EXECUTE FUNCTION public.mdm_licensed_self_service_requests_guard();

-- A retry of the same submission replays its request. The raw key is never kept.
CREATE TABLE public.mdm_licensed_self_service_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    request_id uuid NOT NULL REFERENCES public.mdm_licensed_self_service_requests (id) ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at))
);
CREATE INDEX mdm_licensed_self_service_receipts_device_idx ON public.mdm_licensed_self_service_receipts (device_id, recorded_at);
CREATE INDEX mdm_licensed_self_service_receipts_request_idx ON public.mdm_licensed_self_service_receipts (request_id);

-- The one install made for a request. evidence_id is the inventory command whose
-- answer showed the app, or the install's own declaration that the Mac reported.
CREATE TABLE public.mdm_licensed_self_service_fulfilments (
    request_id uuid PRIMARY KEY REFERENCES public.mdm_licensed_self_service_requests (id) ON DELETE CASCADE,
    install_id uuid NOT NULL UNIQUE REFERENCES public.mdm_apps_books_installs (id) ON DELETE CASCADE,
    confirmed_at timestamptz CHECK (confirmed_at IS NULL OR isfinite(confirmed_at)),
    evidence_source text CHECK (evidence_source IN ('inventory', 'declaration')),
    evidence_id uuid,
    CONSTRAINT mdm_licensed_self_service_fulfilments_evidence_check
        CHECK (num_nonnulls(confirmed_at, evidence_source, evidence_id) IN (0, 3))
);

CREATE FUNCTION public.mdm_licensed_self_service_fulfilments_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF OLD.confirmed_at IS NOT NULL OR NEW.confirmed_at IS NULL THEN
            RAISE EXCEPTION 'licensed request confirmation is recorded once' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT EXISTS (SELECT FROM public.mdm_licensed_self_service_requests r
        JOIN public.mdm_apps_books_installs i ON (i.unit_id, i.adam_id, i.pricing_param, i.enrolment_id) = (r.unit_id, r.adam_id, r.pricing_param, r.enrolment_id)
        WHERE r.id = NEW.request_id AND i.id = NEW.install_id AND i.install_mode = 'Required' AND i.created_at >= r.requested_at) THEN
        RAISE EXCEPTION 'install was not made for this licensed request' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.mdm_licensed_self_service_fulfilments_guard() FROM PUBLIC;
CREATE TRIGGER mdm_licensed_self_service_fulfilments_guard BEFORE INSERT OR UPDATE ON public.mdm_licensed_self_service_fulfilments
    FOR EACH ROW EXECUTE FUNCTION public.mdm_licensed_self_service_fulfilments_guard();

REVOKE ALL ON public.mdm_licensed_self_service_requests, public.mdm_licensed_self_service_receipts, public.mdm_licensed_self_service_fulfilments FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_licensed_self_service_requests, public.mdm_licensed_self_service_receipts, public.mdm_licensed_self_service_fulfilments TO brewmdm_app;
GRANT UPDATE (group_assignment_id, closed_at) ON public.mdm_licensed_self_service_requests TO brewmdm_app;
GRANT UPDATE (confirmed_at, evidence_source, evidence_id) ON public.mdm_licensed_self_service_fulfilments TO brewmdm_app;

-- The app configuration reader rechecks the effective install mode, so it must
-- count an open request too. Only that one branch differs from the prior body.
CREATE OR REPLACE FUNCTION public.mdm_app_config_ddm_material(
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
              -- An open licensed Self Service request makes the exact optional
              -- assignment it names required on its own Mac, as the producer does.
              SELECT CASE WHEN EXISTS (SELECT FROM public.mdm_licensed_self_service_requests asked
                  WHERE asked.group_assignment_id=a.id AND asked.enrolment_id=e.id AND asked.closed_at IS NULL
                    AND asked.authentication_generation=d.authentication_generation
                    AND NOT EXISTS (SELECT FROM public.mdm_licensed_self_service_fulfilments done
                        JOIN public.mdm_apps_books_installs made ON made.id=done.install_id
                        WHERE done.request_id=asked.id AND made.retired_at IS NOT NULL))
                  THEN 'required' ELSE a.install_mode END AS install_mode
              FROM public.mdm_apps_books_group_assignments a
              WHERE (a.unit_id,a.adam_id,a.pricing_param)=(i.unit_id,i.adam_id,i.pricing_param)
                AND a.removed_at IS NULL AND a.group_id IN (SELECT group_id FROM current_groups)
          ) src
      )
$$;

-- Admit the audit event. Its own check after this closes the actor and data.

INSERT INTO public.audit_event_types (event_type) VALUES ('mdm.licensed-self-service.requested');

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_licensed_self_service_check CHECK (
    event_type <> 'mdm.licensed-self-service.requested' OR (
        actor_user_id IS NULL AND actor_device_id IS NOT NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data ?& ARRAY['schemaVersion','unitId','adamId','pricingParam','assignmentId','localUid']
        AND data - ARRAY['schemaVersion','unitId','adamId','pricingParam','assignmentId','localUid'] = '{}'::jsonb
        AND jsonb_typeof(data->'adamId') = 'string' AND jsonb_typeof(data->'pricingParam') = 'string'
        AND jsonb_typeof(data->'localUid') = 'number' AND (data->>'localUid') ~ '^[1-9][0-9]{0,9}$'
        AND (data->>'unitId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (data->>'assignmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    ) IS TRUE) NOT VALID;

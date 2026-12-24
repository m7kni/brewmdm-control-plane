-- brewmdm-migration: 303
-- from-digest: d149e4ba168474615094e91536dbb36e65b137080e31fc4a638ac709261e2c05
-- to-digest: 9608002a7fb55d98177441193a25e75d6ad8bcfcbddd407e67eda190f52f650a
-- The schema of #4716, #4672, #4673, #4732, #4321 and
-- m7kni/brewmdm-linux-agent#61, and live-only unique catalogue identifiers, in
-- one step, ahead of their code. It only adds or widens, so the code before it
-- keeps working.

-- #4668: an Owner or Admin applies a reviewed plan in the console. A receipt and
-- its audit events now name exactly one actor: a token, or a person and their
-- session. minted_by_user_id stays the person in both cases. session_id has no
-- foreign key, so the receipt never holds an expired session open.
ALTER TABLE fleet_config_apply_receipts
    ALTER COLUMN token_id DROP NOT NULL,
    ALTER COLUMN token_scope DROP NOT NULL,
    ADD COLUMN session_id uuid CHECK (session_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    DROP CONSTRAINT fleet_config_apply_receipts_token_scope_check,
    ADD CONSTRAINT fleet_config_apply_receipts_token_scope_check CHECK (token_scope IN ('fleet-config:apply', 'agent:operations')),
    ADD CONSTRAINT fleet_config_apply_receipts_actor_check CHECK (
        (token_id IS NOT NULL) = (token_scope IS NOT NULL) AND num_nonnulls(token_id, session_id) = 1
    );

-- The console applies only the plan of the server's latest comparison, so that
-- comparison keeps the digest of the bytes it planned. A row from before this
-- step has none until the next comparison.
ALTER TABLE fleet_config_git_refresh
    ADD COLUMN bundle_digest bytea CHECK (octet_length(bundle_digest) = 32);

-- #4716, #4672 and #4673 each widen the same three lists, so they are restated
-- once. Settings, platform defaults and package and App Store assignments join
-- the portable keys and the apply ledger. A fleet apply audit event may name
-- those kinds, and a console apply names a person or an agent credential.
ALTER TABLE fleet_config_resource_keys
    DROP CONSTRAINT fleet_config_resource_keys_resource_class_check,
    ADD CONSTRAINT fleet_config_resource_keys_resource_class_check
        CHECK (resource_class IN ('group', 'brewfile', 'ade_definition', 'profile_assignment', 'setting', 'platform_default', 'package_assignment', 'app_store_assignment'));
ALTER TABLE fleet_config_apply_mutations
    DROP CONSTRAINT fleet_config_apply_mutations_kind_check,
    ADD CONSTRAINT fleet_config_apply_mutations_kind_check
        CHECK (kind IN ('StaticGroup', 'DynamicGroup', 'Brewfile', 'ADEDefinition', 'ProfileAssignment', 'Setting', 'PlatformDefault', 'PackageAssignment', 'AppStoreAssignment'));

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_fleet_config_apply_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_fleet_config_apply_check CHECK (
    CASE
        WHEN event_type NOT IN ('fleet-config.resource.applied', 'policy.activated') THEN true
        WHEN event_type = 'policy.activated' AND data = '{}'::jsonb THEN
            actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
        ELSE (
            actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
            AND jsonb_typeof(data) = 'object'
            AND data->'schemaVersion' = '1'::jsonb
            AND (
                (event_type = 'policy.activated'
                    AND data->>'actorKind' = 'api-token' AND data->>'tokenScope' = 'fleet-config:apply'
                    AND jsonb_typeof(data->'tokenId') = 'string' AND data->>'tokenId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data ?& ARRAY['schemaVersion','actorKind','tokenId','tokenScope']
                    AND data - ARRAY['schemaVersion','actorKind','tokenId','tokenScope'] = '{}'::jsonb)
                OR (event_type = 'fleet-config.resource.applied'
                    AND jsonb_typeof(data->'receiptId') = 'string' AND data->>'receiptId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'kind' IN ('StaticGroup','DynamicGroup','Brewfile','ADEDefinition','ProfileAssignment','Setting','PlatformDefault','PackageAssignment','AppStoreAssignment')
                    AND data->>'action' IN ('create','update','delete','adopt')
                    AND (data->>'action' <> 'adopt' OR data->>'kind' <> 'Brewfile')
                    AND jsonb_typeof(data->'key') = 'string' AND data->>'key' ~ '^[a-z0-9]([a-z0-9-]{0,126}[a-z0-9])?$'
                    AND (
                        (data->>'actorKind' = 'api-token' AND data->>'tokenScope' = 'fleet-config:apply'
                            AND jsonb_typeof(data->'tokenId') = 'string' AND data->>'tokenId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                            AND data ?& ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action']
                            AND data - ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action'] = '{}'::jsonb)
                        OR (jsonb_typeof(data->'sourceRevision') = 'string' AND data->>'sourceRevision' ~ '^[0-9a-f]{40}$'
                            AND jsonb_typeof(data->'planDigest') = 'string' AND data->>'planDigest' ~ '^[0-9a-f]{64}$'
                            AND (
                                (data->>'actorKind' = 'user'
                                    AND jsonb_typeof(data->'sessionId') = 'string' AND data->>'sessionId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                    AND data ?& ARRAY['schemaVersion','actorKind','receiptId','sessionId','kind','key','action','sourceRevision','planDigest']
                                    AND data - ARRAY['schemaVersion','actorKind','receiptId','sessionId','kind','key','action','sourceRevision','planDigest'] = '{}'::jsonb)
                                OR (data->>'actorKind' = 'api-token' AND data->>'tokenScope' = 'agent:operations'
                                    AND jsonb_typeof(data->'tokenId') = 'string' AND data->>'tokenId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                    AND data ?& ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action','sourceRevision','planDigest']
                                    AND data - ARRAY['schemaVersion','actorKind','receiptId','tokenId','tokenScope','kind','key','action','sourceRevision','planDigest'] = '{}'::jsonb)
                            ))
                    ))
            )
        ) IS TRUE
    END
) NOT VALID;

-- #4672: one apply credential use saves every setting that apply changes.
ALTER TABLE runtime_settings DROP CONSTRAINT runtime_settings_agent_use_id_key;

-- #4673: a key follows its package or App Store assignment to the row that
-- replaces it, and is released only after withdrawal.

-- A change to one of these assignments ends its row and adds another. The key
-- follows to the new row, whoever makes the change, so that a key always names
-- the newest assignment of its item or app to its group.
CREATE FUNCTION public.fleet_config_follow_assignment() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF TG_TABLE_NAME = 'mdm_package_catalogue_assignments' THEN
        UPDATE public.fleet_config_resource_keys AS bound SET resource_id = NEW.id
            FROM public.mdm_package_catalogue_assignments AS previous
            WHERE bound.resource_class = 'package_assignment' AND bound.resource_id = previous.id AND previous.id <> NEW.id
              AND previous.item_id = NEW.item_id AND previous.group_id = NEW.group_id;
    ELSE
        UPDATE public.fleet_config_resource_keys AS bound SET resource_id = NEW.id
            FROM public.mdm_apps_books_group_assignments AS previous
            WHERE bound.resource_class = 'app_store_assignment' AND bound.resource_id = previous.id AND previous.id <> NEW.id
              AND previous.unit_id = NEW.unit_id AND previous.adam_id = NEW.adam_id
              AND previous.pricing_param = NEW.pricing_param AND previous.group_id = NEW.group_id;
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.fleet_config_follow_assignment() FROM PUBLIC;
CREATE TRIGGER fleet_config_follow_package_assignment AFTER INSERT ON mdm_package_catalogue_assignments
    FOR EACH ROW WHEN (NEW.group_id IS NOT NULL) EXECUTE FUNCTION public.fleet_config_follow_assignment();
CREATE TRIGGER fleet_config_follow_app_store_assignment AFTER INSERT ON mdm_apps_books_group_assignments
    FOR EACH ROW EXECUTE FUNCTION public.fleet_config_follow_assignment();

-- An explicit absent resource ends Git's ownership of an assignment. The row
-- stays as history, so only one that has been withdrawn gives up its key.
CREATE FUNCTION public.fleet_config_release_assignment(target_class text, target_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF target_class NOT IN ('package_assignment', 'app_store_assignment') THEN
        RAISE EXCEPTION 'invalid fleet configuration resource class' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF EXISTS (SELECT 1 FROM public.mdm_package_catalogue_assignments WHERE id = target_id AND withdrawn_at IS NULL)
        OR EXISTS (SELECT 1 FROM public.mdm_apps_books_group_assignments WHERE id = target_id AND removed_at IS NULL) THEN
        RAISE EXCEPTION 'assignment has not been withdrawn' USING ERRCODE = 'foreign_key_violation';
    END IF;
    DELETE FROM public.fleet_config_resource_keys WHERE resource_class = target_class AND resource_id = target_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'fleet configuration resource not found' USING ERRCODE = 'no_data_found';
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.fleet_config_release_assignment(text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.fleet_config_release_assignment(text, uuid) TO brewmdm_app;

-- Retention of DDM status reports. A report nothing reads loses its body and its
-- first receipt. Its digest row stays, so the same report sent again is still
-- known, and ingestion gives the row its body back. The application role may not
-- update a report or delete a receipt, so both go through the functions below.

-- Whether a report states the certificate list. The certificate read and
-- retention share this.
CREATE FUNCTION public.mdm_status_report_carries_certificates(report jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
SELECT (CASE WHEN jsonb_typeof(COALESCE(report #> '{StatusItems,security.certificate.list}', report #> '{StatusItems,security,certificate,list}'))='array'
  THEN jsonb_array_length(COALESCE(report #> '{StatusItems,security.certificate.list}', report #> '{StatusItems,security,certificate,list}'))=jsonb_array_length(jsonb_path_query_array(COALESCE(report #> '{StatusItems,security.certificate.list}', report #> '{StatusItems,security,certificate,list}'), '$[*] ? (@.type()=="object" && @.identifier.type()=="string" && @.identifier != "" && (!exists(@."subject-summary") || @."subject-summary".type()=="string" || @."subject-summary".type()=="null") && (!exists(@."declaration-identifier") || @."declaration-identifier".type()=="string" || @."declaration-identifier".type()=="null") && (!exists(@."data") || @."data".type()=="string" || @."data".type()=="null") && (!exists(@."is-identity") || @."is-identity".type()=="boolean" || @."is-identity".type()=="null") && (!exists(@."_removed") || @."_removed".type()=="boolean" || @."_removed".type()=="null"))'))
   AND jsonb_array_length(COALESCE(report #> '{StatusItems,security.certificate.list}', report #> '{StatusItems,security,certificate,list}'))=(SELECT count(DISTINCT dce_element->>'identifier') FROM jsonb_array_elements(COALESCE(report #> '{StatusItems,security.certificate.list}', report #> '{StatusItems,security,certificate,list}')) dce_element)
  ELSE false END
 AND NOT jsonb_path_exists(report, '$.Errors[*] ? (@.StatusItem == "security.certificate.list")'))
$$;

CREATE INDEX mdm_declaration_status_reports_unpruned_idx
    ON public.mdm_declaration_status_reports (received_at, id) WHERE report <> '{}'::jsonb;

-- Every report received before the cutoff that no reader needs. Kept: the latest
-- full report of the device's current authentication generation, the latest of
-- that generation to state the certificate list, and every report stored state
-- names.
CREATE FUNCTION public.expired_mdm_declaration_status_reports(cutoff timestamptz)
RETURNS TABLE(id uuid, channel text, received_at timestamptz) LANGUAGE sql STABLE AS $$
SELECT r.id, e.device_channel_id, r.received_at
FROM public.mdm_declaration_status_reports r
JOIN public.mdm_enrolments e ON e.id = r.enrolment_id
JOIN public.mdm_devices d ON d.device_channel_id = e.device_channel_id
WHERE r.received_at < cutoff AND r.report <> '{}'::jsonb
  -- The latest full report.
  AND NOT (r.authentication_generation IS NOT DISTINCT FROM d.authentication_generation
    AND COALESCE(r.report->'FullReport' = 'true'::jsonb, false)
    AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_status_reports n
      WHERE n.enrolment_id = r.enrolment_id
        AND n.authentication_generation IS NOT DISTINCT FROM r.authentication_generation
        AND (n.received_at, n.id) > (r.received_at, r.id)
        AND COALESCE(n.report->'FullReport' = 'true'::jsonb, false)))
  -- The latest certificate list.
  AND NOT (r.authentication_generation IS NOT DISTINCT FROM d.authentication_generation
    AND public.mdm_status_report_carries_certificates(r.report)
    AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_status_reports n
      WHERE n.enrolment_id = r.enrolment_id
        AND n.authentication_generation IS NOT DISTINCT FROM r.authentication_generation
        AND (n.received_at, n.id) > (r.received_at, r.id)
        AND public.mdm_status_report_carries_certificates(n.report)))
  -- Stored state that names the report.
  AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_status_facts x
    WHERE x.enrolment_id = r.enrolment_id AND x.report_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_status_ingest x
    WHERE x.enrolment_id = r.enrolment_id AND x.last_report_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_status_ingest x
    WHERE x.enrolment_id = r.enrolment_id AND x.last_applied_report_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_enrolment_device_facts x
    WHERE x.enrolment_id = r.enrolment_id AND x.last_applied_report_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_enrolment_device_facts x
    WHERE x.enrolment_id = r.enrolment_id AND strpos(x.device_facts::text, r.id::text) > 0)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_device_certificates x
    WHERE x.enrolment_id = r.enrolment_id AND x.report_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_device_certificate_expiry_receipts x
    WHERE x.enrolment_id = r.enrolment_id AND x.receipt_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_device_certificate_expiry_receipts x
    WHERE x.enrolment_id = r.enrolment_id AND x.last_positive_receipt_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_app_management_ownership x
    WHERE x.enrolment_id = r.enrolment_id AND x.report_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_ade_managed_migrations x
    WHERE x.declaration_receipt_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_device_os_observations x WHERE x.source_id = r.id)
  AND NOT EXISTS (SELECT 1 FROM public.mdm_cohort_outbox x
    WHERE x.enrolment_id = r.enrolment_id AND x.observation_report_id = r.id)
$$;

-- Prunes those of report_ids that are expired now, at most 1000, with a cutoff at
-- least a day old. The whole rule is above, so a caller cannot prune a report a
-- reader needs. The caller holds each device's channel lock, under which
-- ingestion names a report.
CREATE FUNCTION public.prune_mdm_declaration_status_reports(report_ids uuid[], cutoff timestamptz)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    expired uuid[];
    affected bigint;
BEGIN
    IF report_ids IS NULL OR cardinality(report_ids) > 1000 OR cutoff IS NULL
       OR cutoff > clock_timestamp() - interval '1 day' THEN
        RAISE EXCEPTION 'invalid status report retention input';
    END IF;
    expired := ARRAY(SELECT candidate.id FROM public.expired_mdm_declaration_status_reports(cutoff) candidate
        WHERE candidate.id = ANY(report_ids));
    DELETE FROM mdm_c2_status_first_receipts WHERE report_id = ANY(expired);
    UPDATE mdm_declaration_status_reports SET report = '{}'::jsonb WHERE id = ANY(expired);
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected;
END;
$$;

-- Gives a pruned report its body back. Only the body the row's digest was taken
-- from is accepted, and only on an emptied row.
CREATE FUNCTION public.restore_mdm_declaration_status_report(report_id uuid, body jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    UPDATE mdm_declaration_status_reports SET report = body
    WHERE id = report_id AND report = '{}'::jsonb AND body <> '{}'::jsonb
      AND report_digest = sha256(convert_to(body::text, 'UTF8'));
    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION public.mdm_status_report_carries_certificates(jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.expired_mdm_declaration_status_reports(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.prune_mdm_declaration_status_reports(uuid[], timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.restore_mdm_declaration_status_report(uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mdm_status_report_carries_certificates(jsonb) TO brewmdm_app;
GRANT EXECUTE ON FUNCTION public.expired_mdm_declaration_status_reports(timestamptz) TO brewmdm_app;
GRANT EXECUTE ON FUNCTION public.prune_mdm_declaration_status_reports(uuid[], timestamptz) TO brewmdm_app;
GRANT EXECUTE ON FUNCTION public.restore_mdm_declaration_status_report(uuid, jsonb) TO brewmdm_app;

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

-- m7kni/brewmdm-linux-agent#61: a completion finds an active endpoint by its key,
-- and the audit log names that endpoint when a copied key is refused. The check is
-- the current one with one more class. NOT VALID, as before.
CREATE INDEX device_keys_fingerprint_idx ON public.device_keys (key_fingerprint);

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_device_lifecycle_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_device_lifecycle_check CHECK (
    CASE
        WHEN event_type NOT IN ('device.authentication.anomaly', 'device.authority.revoked', 'device.enrollment.approved',
                'device.enrollment.completed', 'device.enrollment.rejected', 'device.key.rotated',
                'device.retirement.completed', 'device.stopped-reporting', 'device.update-ring.assigned') THEN true
        ELSE (CASE
            WHEN event_type = 'device.authentication.anomaly' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'anomalyClass', 'ceremony', 'expected', 'observed', 'disposition',
                    'deviceId', 'keyId', 'challengeId', 'operationId']
                AND (data - ARRAY['schemaVersion', 'anomalyClass', 'ceremony', 'expected', 'observed', 'disposition',
                    'deviceId', 'keyId', 'challengeId', 'operationId']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'deviceId') = 'string'
                AND (((data->>'deviceId')::uuid)::text) = (data->>'deviceId')
                AND ((data->>'deviceId')::uuid) = subject_id
                AND jsonb_typeof(data->'keyId') = 'string'
                AND (((data->>'keyId')::uuid)::text) = (data->>'keyId')
                AND ((data->>'anomalyClass' = 'session-challenge-unbound'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-bound-to-device-key'
                        AND data->>'observed' = 'challenge-not-bound-to-device-key')
                    OR (data->>'anomalyClass' = 'session-challenge-terminal'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-pending'
                        AND data->>'observed' = 'challenge-terminal')
                    OR (data->>'anomalyClass' = 'session-challenge-expired'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-unexpired'
                        AND data->>'observed' = 'challenge-expired')
                    OR (data->>'anomalyClass' = 'session-challenge-state-invalid'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-state-valid'
                        AND data->>'observed' = 'challenge-state-invalid')
                    OR (data->>'anomalyClass' = 'session-proof-verification-failed'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'proof-valid'
                        AND data->>'observed' = 'proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-current-proof-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'current-key-proof-valid'
                        AND data->>'observed' = 'current-key-proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-proposed-proof-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'proposed-key-proof-valid'
                        AND data->>'observed' = 'proposed-key-proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-proofs-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'current-and-proposed-key-proofs-valid'
                        AND data->>'observed' = 'current-and-proposed-key-proofs-invalid')
                    OR (data->>'anomalyClass' = 'enrolment-key-held-by-active-endpoint'
                        AND data->>'ceremony' = 'device-enrolment'
                        AND data->>'expected' = 'key-not-held-by-active-endpoint'
                        AND data->>'observed' = 'key-held-by-active-endpoint'
                        AND data->>'disposition' = 'refused'))
                AND data->>'disposition' IN ('refused', 'tolerated')
                AND (data->>'disposition' <> 'tolerated'
                    OR data->>'anomalyClass' = 'session-challenge-expired')
                AND ((data->>'ceremony' IN ('device-session', 'device-enrolment')
                        AND jsonb_typeof(data->'challengeId') = 'string'
                        AND (((data->>'challengeId')::uuid)::text) = (data->>'challengeId')
                        AND data->'operationId' = 'null'::jsonb)
                    OR (data->>'ceremony' = 'device-key-rotation'
                        AND jsonb_typeof(data->'operationId') = 'string'
                        AND (((data->>'operationId')::uuid)::text) = (data->>'operationId')
                        AND data->'challengeId' = 'null'::jsonb))
            WHEN event_type IN ('device.authority.revoked', 'device.enrollment.approved', 'device.enrollment.rejected') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type IN ('device.enrollment.completed', 'device.key.rotated', 'device.stopped-reporting') THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'device.retirement.completed' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'retiredCount'
                AND (data - 'retiredCount') = '{}'::jsonb
                AND jsonb_typeof(data->'retiredCount') = 'number'
                AND ((data->>'retiredCount')::bigint) > 0
            WHEN event_type = 'device.update-ring.assigned' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'ring'
                AND (data - 'ring') = '{}'::jsonb
                AND jsonb_typeof(data->'ring') = 'string'
                AND data->>'ring' IN ('canary', 'early', 'broad')
        END) IS TRUE
    END
) NOT VALID;

-- A retired catalogue entry gives up its identifiers, so that an app uploaded
-- with a wrong field can be uploaded again. Live entries stay unique.
ALTER TABLE public.mdm_package_catalogue_items
    DROP CONSTRAINT mdm_package_catalogue_items_installer_identifier_key,
    DROP CONSTRAINT mdm_package_catalogue_items_target_bundle_identifier_key;
CREATE UNIQUE INDEX mdm_package_catalogue_items_live_installer_identifier_key
    ON public.mdm_package_catalogue_items (installer_identifier) WHERE retired_at IS NULL;
CREATE UNIQUE INDEX mdm_package_catalogue_items_live_target_bundle_identifier_key
    ON public.mdm_package_catalogue_items (target_bundle_identifier) WHERE retired_at IS NULL;

-- The dropped tally ran for the life of the enrolment. It now counts from the
-- last applied full report, so start it from the first receipts, all of which
-- are still here: nothing has been pruned yet.
UPDATE public.mdm_declaration_status_ingest ingest SET dropped_tally = COALESCE((
    SELECT sum(receipt.dropped_tally)
    FROM public.mdm_declaration_status_reports report
    JOIN public.mdm_c2_status_first_receipts receipt ON receipt.report_id = report.id
    WHERE report.enrolment_id = ingest.enrolment_id
      AND report.authentication_generation = ingest.authentication_generation
      AND report.received_at >= COALESCE((SELECT max(complete.received_at)
          FROM public.mdm_declaration_status_reports complete
          WHERE complete.enrolment_id = ingest.enrolment_id
            AND complete.authentication_generation = ingest.authentication_generation
            AND complete.report->'FullReport' = 'true'::jsonb), '-infinity')
), 0);

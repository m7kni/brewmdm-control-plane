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

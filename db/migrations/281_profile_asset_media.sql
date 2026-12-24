-- brewmdm-migration: 281
-- from-digest: 7a19ea6e46b13aceb6c8ff078845f7ed3b81153bc652228d5d7f42cf5e9a80da
-- to-digest: 25663a781a7ab6984408b1dc8fdeefb551804967900f6163887db4d189b60b66
-- Existing issued references keep their media type. New references use the
-- XML type from Apple's legacy and legacy.interactive schemas.
CREATE OR REPLACE FUNCTION public.mdm_record_profile_fetch(cert_der bytea, profile uuid, origin_url text, apply_id uuid, served_sha256 bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    matched record;
BEGIN
    SELECT x.id AS action_id, d.authentication_generation, e.id AS enrolment_id, p.id AS profile_id,
        r.id AS declaration_revision_id, p.raw_sha256 INTO STRICT matched
    FROM public.mdm_scep_identities i
    JOIN public.mdm_certificate_auth_associations c ON c.certificate_sha256 = i.certificate_sha256 AND c.device_channel_id = i.device_channel_id
    JOIN public.mdm_devices d ON d.device_channel_id = c.device_channel_id
    JOIN public.mdm_enrolments e ON e.device_channel_id = d.device_channel_id
    JOIN public.mdm_enrolment_declarative_state ddm ON ddm.enrolment_id = e.id
    JOIN public.mdm_profile_assignments a ON a.enrolment_id = e.id
    JOIN public.mdm_profiles p ON p.id = a.desired_profile_id AND p.profile_identifier = a.profile_identifier
    JOIN public.mdm_declarations cfg ON cfg.id = a.profile_declaration_id
    JOIN public.mdm_declaration_revisions r ON r.id = cfg.current_revision_id AND r.declaration_id = cfg.id
    JOIN public.mdm_declaration_assignments ca ON ca.declaration_id = cfg.id AND ca.enrolment_id = e.id
    JOIN public.mdm_profile_route_actions x ON x.assignment_id = a.id AND x.generation = a.generation
        AND x.profile_id = p.id AND x.declaration_id = cfg.id AND x.declaration_server_token = r.server_token
        AND x.action = 'declarative_apply' AND x.state IN ('pending','acknowledged')
    WHERE i.certificate_sha256 = sha256(cert_der) AND i.certificate_der = cert_der
      AND i.revoked_at IS NULL AND i.expires_at > clock_timestamp() AND d.authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid
      AND NOT EXISTS (SELECT FROM public.mdm_retired_device_channels retired WHERE retired.device_channel_id = i.device_channel_id)
      AND NOT EXISTS (SELECT FROM public.mdm_issued_profile_identities issued JOIN public.mdm_retired_profile_lineages retired USING (challenge_sha256)
          WHERE issued.certificate_sha256 = i.certificate_sha256)
      AND (SELECT count(*) FROM public.mdm_certificate_auth_associations sole WHERE sole.certificate_sha256 = i.certificate_sha256) = 1
      AND e.user_channel_id IS NULL AND e.enrolment_type IN ('device','user-enrollment-device') AND e.enabled AND NOT e.checked_out
      AND a.desired_present AND a.blocking_predecessor_queue_id IS NULL AND a.desired_route = 'declarative'
      AND p.id = profile AND p.raw_sha256 = served_sha256 AND sha256(p.raw_profile) = served_sha256
      AND cfg.origin = 'profile_route' AND cfg.archived_at IS NULL
      AND cfg.declaration_type = CASE a.presentation WHEN 'interactive' THEN 'com.apple.configuration.legacy.interactive' ELSE 'com.apple.configuration.legacy' END
      AND (r.payload->>'VisibleName') IS NOT DISTINCT FROM a.visible_name
      AND ((x.asset_server_token IS NULL AND NOT (r.payload ? 'ProfileAssetReference')
            AND r.payload->>'ProfileURL' = origin_url || '/mdm/v1/profiles/' || p.id::text)
        OR (NOT (r.payload ? 'ProfileURL') AND EXISTS (
            SELECT FROM public.mdm_declarations asset
            JOIN public.mdm_declaration_revisions ar ON ar.id = asset.current_revision_id AND ar.declaration_id = asset.id
            JOIN public.mdm_declaration_assignments aa ON aa.declaration_id = asset.id AND aa.enrolment_id = e.id
            WHERE asset.identifier = r.payload->>'ProfileAssetReference' AND asset.identifier = cfg.identifier || '.asset'
              AND asset.origin = 'profile_route' AND asset.declaration_type = 'com.apple.asset.data' AND asset.archived_at IS NULL
              AND ar.server_token = x.asset_server_token AND ar.payload#>>'{Authentication,Type}' = 'MDM'
              AND ar.payload#>>'{Reference,DataURL}' = origin_url || '/mdm/v1/profiles/' || p.id::text
              AND ar.payload#>>'{Reference,Hash-SHA-256}' = encode(p.raw_sha256,'hex')
              AND ar.payload#>>'{Reference,Size}' = octet_length(p.raw_profile)::text
              AND ar.payload#>>'{Reference,ContentType}' IN ('application/x-apple-aspen-config', 'application/xml'))));
    IF matched.action_id IS DISTINCT FROM apply_id THEN RETURN false; END IF;
    INSERT INTO public.mdm_profile_fetch_receipts (action_id, authentication_generation, enrolment_id, profile_id, declaration_revision_id, raw_sha256)
        VALUES (matched.action_id, matched.authentication_generation, matched.enrolment_id, matched.profile_id, matched.declaration_revision_id, matched.raw_sha256)
        ON CONFLICT DO NOTHING;
    RETURN true;
EXCEPTION WHEN no_data_found OR too_many_rows THEN RETURN false;
END;
$$;

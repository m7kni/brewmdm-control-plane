-- brewmdm-migration: 270
-- from-digest: 4c0e9e2abd11eb8cb14839b758f3bbbd6a2762535c485d6e99814981b45b3100
-- to-digest: 12e6a1d8a0b552e315d311ca4cb43207c0a1a85cfd32d794f991ac895ea3b15f
-- A suggestion is not confirmation. Only a new interactive receipt may name
-- an occurrence. Insert it and stage the exact selection in one transaction;
-- the private stage guard spends the occurrence before the deferred FK runs.
ALTER TABLE public.device_enrollment_approvals
    ADD COLUMN reader_occurrence_id uuid UNIQUE REFERENCES public.device_reader_occurrences(id) DEFERRABLE INITIALLY DEFERRED,
    ADD COLUMN reader_actor_session_id uuid,
    ADD COLUMN reader_agent_use_id uuid REFERENCES public.api_token_audit_events(id),
    ADD COLUMN reader_withdrawn_at timestamptz,
    ADD CONSTRAINT reader_confirmation_shape CHECK (CASE WHEN reader_occurrence_id IS NULL THEN
        num_nonnulls(reader_actor_session_id,reader_agent_use_id,reader_withdrawn_at)=0
    ELSE (decision='approved' AND approval_source='interactive' AND isfinite(decided_at)
        AND num_nonnulls(reader_actor_session_id,reader_agent_use_id)=1
        AND '00000000-0000-0000-0000-000000000000'::uuid <> ALL(ARRAY[reader_occurrence_id,receipt_id,claim_id,
            owner_user_id,coalesce(reader_actor_session_id,reader_agent_use_id)])
        AND (reader_withdrawn_at IS NULL OR (isfinite(reader_withdrawn_at) AND reader_withdrawn_at>=decided_at))) IS TRUE END);

CREATE FUNCTION public.guard_reader_confirmation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.reader_withdrawn_at IS NULL THEN RETURN NEW; END IF;
    ELSIF NEW.reader_occurrence_id IS NULL AND OLD.reader_occurrence_id IS NULL
        AND (NEW.claim_id,NEW.receipt_id) IS NOT DISTINCT FROM (OLD.claim_id,OLD.receipt_id) THEN
        RETURN NEW;
    ELSIF OLD.reader_withdrawn_at IS NULL AND NEW.reader_withdrawn_at IS NOT NULL
        AND (to_jsonb(NEW)-'reader_withdrawn_at') = (to_jsonb(OLD)-'reader_withdrawn_at') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'reader confirmation may only be withdrawn once' USING ERRCODE='23514';
END;
$$;
REVOKE ALL ON FUNCTION public.guard_reader_confirmation() FROM PUBLIC;
CREATE TRIGGER reader_confirmation BEFORE INSERT OR UPDATE ON public.device_enrollment_approvals
    FOR EACH ROW EXECUTE FUNCTION public.guard_reader_confirmation();

-- Narrow the four existing entry points. The private passive history and
-- ordinary/pre-authorised claim paths do not confer interactive authority.
CREATE OR REPLACE FUNCTION public.stage_reader_pair(claim uuid, previous_occurrence uuid, selection public.device_reader_stage)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF selection IS DISTINCT FROM NULL AND (NOT public.reader_selection_current(selection)
        OR NOT EXISTS (SELECT 1 FROM public.device_enrollment_approvals a WHERE a.claim_id=claim
            AND a.receipt_id=selection.approval_receipt_id AND a.reader_occurrence_id=selection.occurrence_id
            AND a.reader_withdrawn_at IS NULL)) THEN RETURN false; END IF;
    UPDATE public.device_enrollment_claims c SET reader_stage=selection
        WHERE c.id=claim AND c.status='approved'
          AND (c.reader_stage).occurrence_id IS NOT DISTINCT FROM previous_occurrence;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.reader_selection_current(s public.device_reader_stage) RETURNS boolean
LANGUAGE sql SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.mdm_profile_assignments a
        JOIN public.mdm_profile_route_actions x ON x.assignment_id=a.id AND x.generation=a.generation
        JOIN public.mdm_profile_intent_receipts i ON i.assignment_id=a.id AND i.generation=a.generation
        JOIN public.mdm_profiles p ON p.id=a.desired_profile_id
        JOIN public.mdm_enrolments e ON e.id=a.enrolment_id AND e.enrolment_type='device' AND e.user_channel_id IS NULL
        JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='macos'
        JOIN public.mdm_declarations cfg ON cfg.id=a.profile_declaration_id AND cfg.id=s.configuration_id
        JOIN public.mdm_declaration_revisions cr ON cr.id=cfg.current_revision_id AND cr.declaration_id=cfg.id
        JOIN public.mdm_declarations act ON act.id=s.activation_id AND act.declaration_class='activation'
        JOIN public.mdm_declaration_revisions ar ON ar.id=act.current_revision_id AND ar.declaration_id=act.id
        JOIN public.mdm_declaration_assignments ca ON ca.declaration_id=cfg.id AND ca.enrolment_id=e.id
        JOIN public.mdm_declaration_assignments aa ON aa.declaration_id=act.id AND aa.enrolment_id=e.id
        LEFT JOIN public.mdm_profile_documents doc ON doc.assignment_id=a.id
        LEFT JOIN public.mdm_profile_library_revisions lib ON lib.profile_id=p.id
        LEFT JOIN public.mdm_declarations asset ON asset.identifier=cr.payload->>'ProfileAssetReference'
        LEFT JOIN public.mdm_declaration_revisions sr ON sr.id=asset.current_revision_id AND sr.declaration_id=asset.id
        JOIN public.mdm_declaration_status_facts fact ON fact.enrolment_id=e.id AND fact.path='management.declarations'
        JOIN public.mdm_declaration_status_reports report ON report.id=fact.report_id AND report.enrolment_id=e.id
            AND report.authentication_generation=d.authentication_generation
        JOIN public.mdm_activation_lock_authentications auth ON auth.device_channel_id=e.device_channel_id
            AND auth.authentication_generation=d.authentication_generation
        -- The floor pins the acknowledged ProfileList queue position for this apply,
        -- not an unrelated report tally or the assignment generation.
        JOIN public.mdm_profile_route_actions obs ON obs.assignment_id=a.id AND obs.generation=a.generation
            AND obs.action='declarative_observation' AND obs.profile_id=p.id AND obs.declaration_id=cfg.id
            AND obs.state='acknowledged' AND obs.profile_list_ownership='declarative_managed'
            AND obs.declaration_server_token=x.declaration_server_token AND obs.asset_server_token IS NOT DISTINCT FROM x.asset_server_token
        JOIN public.mdm_profile_command_ownership own ON own.assignment_id=a.id AND own.generation=a.generation
            AND own.action_id=obs.id AND own.profile_id=p.id AND own.declaration_id=cfg.id
        JOIN public.mdm_enrolment_queue q ON q.id=own.queue_id AND q.enrolment_id=e.id AND q.state='acknowledged'
            AND q.queue_position=s.observation_floor AND q.sent_at>=auth.authenticated_at AND q.sent_at>=x.created_at
        JOIN public.mdm_commands cmd ON cmd.id=q.command_id AND cmd.command_uuid=own.command_uuid AND cmd.request_type='ProfileList'
        JOIN public.mdm_command_results result ON result.queue_id=q.id AND result.command_id=cmd.id AND result.enrolment_id=e.id
            AND result.status='Acknowledged' AND result.received_at>=q.sent_at AND result.received_at<=clock_timestamp()
        WHERE a.id=s.assignment_id AND a.authority_receipt_id=i.id AND a.profile_identifier=p.profile_identifier
          AND p.archived_at IS NULL AND cfg.archived_at IS NULL AND act.archived_at IS NULL AND asset.archived_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM public.mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
          AND doc.current_revision_id IS NOT DISTINCT FROM s.document_revision_id
          AND (doc.id IS NULL OR EXISTS (SELECT 1 FROM public.mdm_profile_document_revisions dr
                WHERE dr.id=doc.current_revision_id AND dr.profile_id=p.id AND dr.document_id=doc.id))
          AND lib.revision IS NOT DISTINCT FROM s.library_revision
          AND cfg.origin='profile_route' AND cfg.declaration_type IN ('com.apple.configuration.legacy','com.apple.configuration.legacy.interactive')
          AND act.origin='profile_route' AND act.identifier=cfg.identifier||'.activation' AND act.declaration_type='com.apple.activation.simple'
          AND CASE WHEN cr.payload ? 'ProfileAssetReference' THEN
              NOT (cr.payload ? 'ProfileURL') AND asset.id=s.asset_id AND sr.id=s.asset_revision_id
              AND asset.origin='profile_route' AND asset.declaration_class='asset' AND asset.declaration_type='com.apple.asset.data'
              AND sr.server_token=x.asset_server_token AND sha256(convert_to(sr.server_token,'UTF8'))=s.asset_token_sha256
              AND EXISTS (SELECT 1 FROM public.mdm_declaration_assignments sa WHERE sa.declaration_id=asset.id AND sa.enrolment_id=e.id)
              AND sr.payload#>>'{Reference,DataURL}' ~ ('^https://[^/]+/mdm/v1/profiles/'||p.id::text||'$')
          ELSE x.asset_server_token IS NULL AND num_nonnulls(s.asset_id,s.asset_revision_id,s.asset_token_sha256)=0
              AND cr.payload->>'ProfileURL' ~ ('^https://[^/]+/mdm/v1/profiles/'||p.id::text||'$') END
          AND report.received_at>=x.created_at AND report.received_at>=auth.authenticated_at AND report.received_at<=clock_timestamp()
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_status_facts bad
              JOIN public.mdm_declaration_status_reports br ON br.id=bad.report_id AND br.enrolment_id=bad.enrolment_id
              WHERE bad.enrolment_id=e.id AND bad.path='management.declarations[unavailable]'
                AND br.authentication_generation=d.authentication_generation)
          AND NOT EXISTS (
              SELECT 1 FROM (VALUES ('activations',act.identifier,ar.server_token),('configurations',cfg.identifier,cr.server_token),
                  ('assets',asset.identifier,sr.server_token)) AS expected(category,identifier,token)
              WHERE expected.identifier IS NOT NULL AND NOT (
                  SELECT count(*)=1 AND bool_and((entry->>'server-token'=expected.token AND entry->'active'='true'::jsonb
                      AND entry->>'valid'='valid' AND CASE WHEN NOT (entry ? 'reasons') THEN true
                          WHEN jsonb_typeof(entry->'reasons')='array' THEN NOT EXISTS (
                              SELECT 1 FROM jsonb_array_elements(entry->'reasons') reason
                              WHERE starts_with(reason->>'code','Error.') OR starts_with(reason->>'code','Info.NotReferencedBy')) ELSE false END) IS TRUE)
                  FROM jsonb_array_elements(CASE WHEN jsonb_typeof(fact.value->expected.category)='array'
                      THEN fact.value->expected.category ELSE '[]'::jsonb END) entry
                  WHERE entry->>'identifier'=expected.identifier))
          AND sha256(convert_to(d.device_channel_id,'UTF8'))=s.channel_sha256
          AND sha256(convert_to(p.profile_identifier,'UTF8'))=s.identifier_sha256
          AND x.state='acknowledged' AND x.declaration_id=cfg.id AND x.declaration_server_token=cr.server_token
          AND cfg.declaration_class='configuration' AND cr.id=s.configuration_revision_id AND ar.id=s.activation_revision_id
          AND ar.payload->'StandardConfigurations' @> jsonb_build_array(cfg.identifier)
          AND sha256(convert_to(cr.server_token,'UTF8'))=s.configuration_token_sha256
          AND sha256(convert_to(ar.server_token,'UTF8'))=s.activation_token_sha256
          AND a.generation=s.assignment_generation AND a.desired_present
          AND a.desired_route='declarative' AND a.desired_profile_id=s.profile_id
          AND a.transition_state='effective' AND a.effective_profile_id=s.profile_id AND a.effective_route='declarative'
          AND x.id=s.apply_action_id AND x.action='declarative_apply' AND x.profile_id=s.profile_id
          AND i.id=s.intent_receipt_id AND i.desired_present AND i.desired_profile_id=s.profile_id
          AND p.raw_sha256=s.raw_sha256 AND p.profile_uuid=s.payload_uuid
          AND e.id=s.enrolment_id AND e.enabled AND NOT e.checked_out
          AND d.authentication_generation=s.authentication_generation)
$$;

CREATE OR REPLACE FUNCTION public.reader_pair_pin(claim uuid, challenge uuid)
RETURNS public.device_reader_stage LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT c.reader_stage FROM public.device_enrollment_claims c
    JOIN public.device_enrollment_approvals approval ON approval.claim_id=c.id
        AND approval.receipt_id=(c.reader_stage).approval_receipt_id
        AND approval.reader_occurrence_id=(c.reader_stage).occurrence_id AND approval.reader_withdrawn_at IS NULL
    WHERE c.id=claim AND c.reader_stage IS DISTINCT FROM NULL AND public.reader_stage_authorized(c)
      AND public.reader_selection_current(c.reader_stage)
      AND (challenge IS NULL OR EXISTS (SELECT 1 FROM public.device_authentication_challenges h
           WHERE h.id=challenge AND h.proposal_kind='reader-pair-v1' AND h.status='pending'
             AND h.expires_at>clock_timestamp() AND h.reader_occurrence_id=(c.reader_stage).occurrence_id))
$$;

CREATE OR REPLACE FUNCTION public.issue_reader_pair_challenge(claim uuid, occurrence uuid, challenge uuid,
    challenge_hash bytea, proposal_hash bytea, issued timestamptz, expires timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO public.device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,
        platform,homebrew_prefix,purpose,status,issued_at,expires_at,proposal_kind,reader_occurrence_id)
    SELECT challenge,c.reserved_device_id,c.reserved_key_id,challenge_hash,proposal_hash,'macos','/opt/homebrew',
        'claim-consumption','pending',issued,expires,'reader-pair-v1',occurrence
    FROM public.device_enrollment_claims c
    JOIN public.device_enrollment_approvals approval ON approval.claim_id=c.id
        AND approval.receipt_id=(c.reader_stage).approval_receipt_id
        AND approval.reader_occurrence_id=(c.reader_stage).occurrence_id AND approval.reader_withdrawn_at IS NULL
    WHERE c.id=claim AND (c.reader_stage).occurrence_id=occurrence
        AND public.reader_selection_current(c.reader_stage);
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.reader_pair_matches(endpoint uuid, enrolment uuid, generation uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.device_reader_associations a
        JOIN public.device_enrollment_approvals approval ON approval.claim_id=a.claim_id
            AND approval.reader_occurrence_id=a.occurrence_id AND approval.reader_withdrawn_at IS NULL
        JOIN public.brewmdm_instance_identity i ON i.instance_id=a.instance_id
        JOIN public.managed_endpoints m ON m.id=a.device_id AND m.status='active' AND m.platform='macos'
        JOIN public.mdm_enrolments e ON e.id=a.enrolment_id AND e.enabled AND NOT e.checked_out
            AND e.enrolment_type='device' AND e.user_channel_id IS NULL
        JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=a.authentication_generation
        JOIN public.mdm_agent_device_correlations c ON c.device_channel_id=d.device_channel_id
            AND c.agent_device_id=a.device_id AND c.status='verified'
        JOIN public.mdm_enrolment_validation_target target ON target.enrolment_id=e.id AND target.platform='macos'
        JOIN public.mdm_activation_lock_authentications w ON w.device_channel_id=d.device_channel_id AND w.authentication_generation=d.authentication_generation
        JOIN public.mdm_issued_access_rights rights ON rights.enrolment_id=e.id
        WHERE a.device_id=endpoint AND a.enrolment_id=enrolment AND a.authentication_generation=generation
          AND NOT EXISTS (SELECT 1 FROM public.mdm_retirement_enrolments r WHERE r.enrolment_id=e.id
              AND NOT EXISTS (SELECT 1 FROM public.mdm_device_channel_reinstatements b WHERE b.retirement_id=r.retirement_id))
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_device_correlations other WHERE other.agent_device_id=a.device_id
              AND other.id<>c.id AND other.status IN ('verified','high')))
$$;

-- Only activation is device-attributed. Preserve the earlier device exceptions.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_check2;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_check2 CHECK (
CASE
    WHEN event_type = 'device.reader-pair.activated' THEN true
    WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true
    WHEN (event_type = 'brewfile.source-revised'::text) THEN true
    ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND ((actor_device_id IS NULL) OR (event_type = 'operation.created'::text))) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
END) NOT VALID;

-- Keep every earlier event branch. The seven new envelopes are closed below.

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_event_type_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_event_type_check CHECK (
CASE WHEN event_type IN (
    'mdm.app-configuration.saved',
    'mdm.app-configuration.assigned',
    'mdm.app-configuration.withdrawn',
    'mdm.app-configuration.delivery',
    'device.reader-pair.confirmed',
    'device.reader-pair.activated',
    'device.reader-pair.withdrawn') THEN true ELSE (
CASE WHEN event_type = 'device-message.sent' THEN
    true
ELSE (
CASE WHEN event_type IN ('mdm.directory-assignment.set', 'mdm.directory-assignment.ended', 'mdm.operator-details.changed') THEN
    true
ELSE (
CASE WHEN event_type = 'homebrew.mirror-assignment.withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.account-driven.authenticated', 'mdm.account-driven.refused', 'mdm.account-driven.profile-issued', 'mdm.package-catalogue.release-source-changed', 'mdm.package-catalogue.release-checked', 'mdm.package-catalogue.patcher-label-changed', 'mdm.third-party-patcher.rollout-assignment-set', 'mdm.third-party-patcher.rollout-assignment-withdrawn', 'mdm.ade.sign-in.policy-saved', 'mdm.ade.sign-in.completed', 'mdm.ade.sign-in.refused', 'mdm.enrolment.acme-identity-issued', 'mdm.enrolment.identity-replacement-requested', 'mdm.profile.downloaded', 'mdm.activation-lock.server-code-admitted', 'mdm.activation-lock.server-code-settled') THEN true ELSE (
CASE WHEN event_type IN ('api-token.preauthorization-grant.changed', 'mdm.beta-programme.choice-set', 'mdm.apps-books.device-licences-set', 'mdm.apps-books.removal-queued', 'device.attachment.added', 'device.attachment.removed', 'mdm.service-ca.issuing-retired', 'mdm.service-ca.certificate-issued', 'mdm.service-ca.certificate-revoked', 'mdm.package-catalogue.scripts-changed') THEN true ELSE (
CASE WHEN event_type IN ('version-lock.group-lock.set', 'version-lock.group-lock.withdrawn', 'mdm.service-ca.issuing-requested', 'mdm.service-ca.issuing-activated', 'mdm.enrolment.first-hold-ended', 'access.user.device-scope.changed', 'mdm.package-catalogue.delivery-route-changed') THEN true ELSE (
CASE WHEN event_type IN ('managed-script.revision-created','managed-script.assignment-changed','managed-script.run-requested') THEN true ELSE (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (true)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                CASE
                    WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                    ELSE false
                END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                CASE event_type
                    WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                    WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                    WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                    WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                    WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                    WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                    WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                    WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                    WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                    WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                    WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                    WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                    ELSE false
                END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (event_type = ANY (ARRAY['foundation.started'::text, 'user.bootstrapped'::text, 'user.authenticated'::text, 'credential.disabled'::text, 'recovery.session.created'::text, 'recovery.address.registered'::text, 'recovery.address.changed'::text, 'recovery.token.issued'::text, 'recovery.token.consumed'::text, 'recovery.token.failed'::text, 'recovery.request.unknown'::text, 'development.authentication.used'::text, 'device.enrollment.approved'::text, 'device.enrollment.rejected'::text, 'device.enrollment.completed'::text, 'device.authentication.anomaly'::text, 'device.key.rotated'::text, 'device.authority.revoked'::text, 'device.retirement.completed'::text, 'device.update-ring.assigned'::text, 'device.stopped-reporting'::text, 'diagnostics.levels.changed'::text, 'homebrew-inventory-observation-accepted'::text, 'homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text, 'policy.activated'::text, 'retention.maintenance.completed'::text, 'retention.policy.changed'::text, 'invitation.created'::text, 'invitation.accepted'::text, 'operation.created'::text, 'operation.cancelled'::text, 'operation.schedule.created'::text, 'operation.schedule.cancelled'::text, 'operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text, 'export.materialized'::text, 'homebrew.mirror-assignment.published'::text, 'user.role.changed'::text, 'user.disabled'::text, 'user.reinstated'::text, 'user.removed'::text, 'export.downloaded'::text, 'sensitive.value.read'::text, 'onboarding.dismissed'::text, 'mdm.push.token-dead'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text, 'mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text, 'mdm.bootstrap-token.missing'::text, 'mdm.profile-removal.requested'::text, 'mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text, 'device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text, 'device.enrollment.preauthorization.revoke-refused'::text]))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text) OR (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])))) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_actor_subject_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_actor_subject_check CHECK (
CASE WHEN event_type IN (
    'mdm.app-configuration.saved',
    'mdm.app-configuration.assigned',
    'mdm.app-configuration.withdrawn',
    'mdm.app-configuration.delivery',
    'device.reader-pair.confirmed',
    'device.reader-pair.activated',
    'device.reader-pair.withdrawn') THEN true ELSE (
CASE WHEN event_type = 'device-message.sent' THEN
    (actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid)
ELSE (
CASE WHEN event_type IN ('mdm.directory-assignment.set', 'mdm.directory-assignment.ended', 'mdm.operator-details.changed') THEN
    (actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid)
ELSE (
CASE WHEN event_type = 'homebrew.mirror-assignment.withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.account-driven.authenticated', 'mdm.account-driven.refused', 'mdm.account-driven.profile-issued', 'mdm.package-catalogue.release-source-changed', 'mdm.package-catalogue.release-checked', 'mdm.package-catalogue.patcher-label-changed', 'mdm.third-party-patcher.rollout-assignment-set', 'mdm.third-party-patcher.rollout-assignment-withdrawn', 'mdm.ade.sign-in.policy-saved', 'mdm.ade.sign-in.completed', 'mdm.ade.sign-in.refused', 'mdm.enrolment.acme-identity-issued', 'mdm.enrolment.identity-replacement-requested', 'mdm.profile.downloaded', 'mdm.activation-lock.server-code-admitted', 'mdm.activation-lock.server-code-settled') THEN true ELSE (
CASE WHEN event_type IN ('api-token.preauthorization-grant.changed', 'mdm.beta-programme.choice-set', 'mdm.apps-books.device-licences-set', 'mdm.apps-books.removal-queued', 'device.attachment.added', 'device.attachment.removed', 'mdm.service-ca.issuing-retired', 'mdm.service-ca.certificate-issued', 'mdm.service-ca.certificate-revoked', 'mdm.package-catalogue.scripts-changed') THEN true ELSE (
CASE WHEN event_type IN ('version-lock.group-lock.set', 'version-lock.group-lock.withdrawn', 'mdm.service-ca.issuing-requested', 'mdm.service-ca.issuing-activated', 'mdm.enrolment.first-hold-ended', 'access.user.device-scope.changed', 'mdm.package-catalogue.delivery-route-changed') THEN true ELSE (
CASE WHEN event_type IN ('managed-script.revision-created','managed-script.assignment-changed','managed-script.run-requested') THEN true ELSE (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'sensitive.value.read' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND
                CASE
                    WHEN (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])) THEN ((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND ((subject_id)::text = (data ->> 'recordId'::text)))
                    ELSE (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                    CASE
                        WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                        ELSE false
                    END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                    CASE event_type
                        WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                        WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                        WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                        WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                        WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                        WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                        WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                        WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                        WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                        WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                        ELSE false
                    END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (((event_type = 'foundation.started'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'user.bootstrapped'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'user.authenticated'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL) AND (actor_user_id = subject_id)) OR ((event_type = 'credential.disabled'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'recovery.session.created'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['recovery.address.registered'::text, 'recovery.address.changed'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL) AND (actor_user_id = subject_id)) OR ((event_type = ANY (ARRAY['recovery.token.issued'::text, 'recovery.token.consumed'::text, 'recovery.token.failed'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'recovery.request.unknown'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'development.authentication.used'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.approved'::text, 'device.enrollment.rejected'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.completed'::text, 'device.authentication.anomaly'::text, 'device.key.rotated'::text, 'device.stopped-reporting'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'device.authority.revoked'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'device.retirement.completed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NULL)) OR ((event_type = 'device.update-ring.assigned'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'diagnostics.levels.changed'::text) AND (actor_user_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['homebrew-inventory-observation-accepted'::text, 'homebrew.containment-violation'::text, 'homebrew.containment-recorded'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'policy.activated'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'retention.maintenance.completed'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'retention.policy.changed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NULL)) OR ((event_type = 'invitation.created'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'invitation.accepted'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'operation.created'::text) AND (subject_id IS NOT NULL) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL)) OR ((actor_user_id IS NULL) AND (actor_device_id IS NOT NULL)))) OR ((event_type = 'operation.cancelled'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['operation.schedule.created'::text, 'operation.schedule.cancelled'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'export.materialized'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'homebrew.mirror-assignment.published'::text) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['user.role.changed'::text, 'user.disabled'::text, 'user.reinstated'::text, 'user.removed'::text, 'export.downloaded'::text, 'sensitive.value.read'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'onboarding.dismissed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id = actor_user_id)) OR ((event_type = ANY (ARRAY['mdm.push.token-dead'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text])) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text])) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'mdm.profile-removal.requested'::text) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'mdm.bootstrap-token.missing'::text) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.revoke-refused'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NULL)))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text))
                END) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_check CHECK (
CASE WHEN event_type IN (
    'mdm.app-configuration.saved',
    'mdm.app-configuration.assigned',
    'mdm.app-configuration.withdrawn',
    'mdm.app-configuration.delivery',
    'device.reader-pair.confirmed',
    'device.reader-pair.activated',
    'device.reader-pair.withdrawn') THEN true ELSE (
CASE WHEN event_type = 'device-message.sent' THEN
    (jsonb_typeof(data) = 'object' AND data -> 'schemaVersion' = '1'::jsonb
        AND data - ARRAY['schemaVersion', 'targetKind', 'targetId'] = '{}'::jsonb
        AND data ->> 'targetKind' IN ('device', 'group')
        AND jsonb_typeof(data -> 'targetId') = 'string'
        AND data ->> 'targetId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data ->> 'targetId' <> '00000000-0000-0000-0000-000000000000') IS TRUE
ELSE (
CASE WHEN event_type IN ('mdm.directory-assignment.set', 'mdm.directory-assignment.ended', 'mdm.operator-details.changed') THEN
    (jsonb_typeof(data) = 'object' AND data -> 'schemaVersion' = '1'::jsonb AND
        CASE event_type
        WHEN 'mdm.directory-assignment.set' THEN
            (data - ARRAY['schemaVersion', 'assignmentId', 'source'] = '{}'::jsonb
            AND jsonb_typeof(data -> 'assignmentId') = 'string'
            AND data ->> 'assignmentId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data ->> 'assignmentId' <> '00000000-0000-0000-0000-000000000000'
            AND data ->> 'source' IN ('enrolment', 'manual'))
        WHEN 'mdm.directory-assignment.ended' THEN
            (data - ARRAY['schemaVersion', 'assignmentId', 'reason'] = '{}'::jsonb
            AND jsonb_typeof(data -> 'assignmentId') = 'string'
            AND data ->> 'assignmentId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data ->> 'assignmentId' <> '00000000-0000-0000-0000-000000000000'
            AND data ->> 'reason' IN ('reassigned', 'retired', 'cleared'))
        WHEN 'mdm.operator-details.changed' THEN
            (data - ARRAY['schemaVersion', 'fields'] = '{}'::jsonb
            AND data -> 'fields' IN ('["assetTag"]'::jsonb, '["department"]'::jsonb, '["location"]'::jsonb, '["assetTag","department"]'::jsonb, '["assetTag","location"]'::jsonb, '["department","location"]'::jsonb, '["assetTag","department","location"]'::jsonb, '["logicalName"]'::jsonb))
        ELSE false
        END) IS TRUE
ELSE (
CASE WHEN event_type IN ('mdm.account-driven.authenticated', 'mdm.account-driven.refused', 'mdm.account-driven.profile-issued', 'mdm.package-catalogue.release-source-changed', 'mdm.package-catalogue.release-checked', 'mdm.package-catalogue.patcher-label-changed', 'mdm.third-party-patcher.rollout-assignment-set', 'mdm.third-party-patcher.rollout-assignment-withdrawn', 'mdm.ade.sign-in.policy-saved', 'mdm.ade.sign-in.completed', 'mdm.ade.sign-in.refused', 'mdm.enrolment.acme-identity-issued', 'mdm.enrolment.identity-replacement-requested', 'mdm.profile.downloaded', 'mdm.activation-lock.server-code-admitted', 'mdm.activation-lock.server-code-settled') THEN true ELSE (
CASE WHEN event_type IN ('api-token.preauthorization-grant.changed', 'mdm.beta-programme.choice-set', 'mdm.apps-books.device-licences-set', 'mdm.apps-books.removal-queued', 'device.attachment.added', 'device.attachment.removed', 'mdm.service-ca.issuing-retired', 'mdm.service-ca.certificate-issued', 'mdm.service-ca.certificate-revoked', 'mdm.package-catalogue.scripts-changed') THEN true ELSE (
CASE WHEN event_type IN ('version-lock.group-lock.set', 'version-lock.group-lock.withdrawn', 'mdm.service-ca.issuing-requested', 'mdm.service-ca.issuing-activated', 'mdm.enrolment.first-hold-ended', 'access.user.device-scope.changed', 'mdm.package-catalogue.delivery-route-changed') THEN true ELSE (
CASE WHEN event_type IN ('managed-script.revision-created','managed-script.assignment-changed','managed-script.run-requested') THEN true ELSE (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (data = '{}'::jsonb)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'sensitive.value.read' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND
                CASE
                    WHEN (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])) THEN ((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['sessionId'::text, 'recordId'::text, 'reason'::text]) AND ((data - ARRAY['sessionId'::text, 'recordId'::text, 'reason'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'sessionId'::text)) = 'string'::text) AND (jsonb_typeof((data -> 'recordId'::text)) = 'string'::text) AND ((data ->> 'sessionId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text) AND ((data ->> 'recordId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['accepted'::text, 'invalid-request'::text, 'upload-invalid'::text, 'stale'::text, 'pending'::text, 'server-change'::text, 'acknowledgment-required'::text, 'custody-unavailable'::text, 'provider-unavailable'::text, 'rate-limited'::text])))
                    ELSE (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                    CASE
                        WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                        ELSE false
                    END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                    CASE event_type
                        WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                        WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                        WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                        WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                        WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                        WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                        WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                        WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                        WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                        WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                        ELSE false
                    END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (((event_type <> ALL (ARRAY['mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text, 'device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text, 'device.enrollment.preauthorization.revoke-refused'::text])) AND (((data = '{}'::jsonb) AND (event_type <> ALL (ARRAY['development.authentication.used'::text, 'device.authentication.anomaly'::text, 'device.retirement.completed'::text, 'device.update-ring.assigned'::text, 'diagnostics.levels.changed'::text, 'homebrew-inventory-observation-accepted'::text, 'homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text, 'retention.maintenance.completed'::text, 'retention.policy.changed'::text, 'invitation.created'::text, 'invitation.accepted'::text, 'operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text, 'mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text, 'mdm.bootstrap-token.missing'::text, 'mdm.profile-removal.requested'::text]))) OR ((event_type = 'development.authentication.used'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'outcome'::text) AND ((data - 'outcome'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'outcome'::text)) = 'string'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['accepted'::text, 'refused'::text]))) OR ((event_type = 'device.authentication.anomaly'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'anomalyClass'::text, 'ceremony'::text, 'expected'::text, 'observed'::text, 'disposition'::text, 'deviceId'::text, 'keyId'::text, 'challengeId'::text, 'operationId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyClass'::text, 'ceremony'::text, 'expected'::text, 'observed'::text, 'disposition'::text, 'deviceId'::text, 'keyId'::text, 'challengeId'::text, 'operationId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'deviceId'::text)) = 'string'::text) AND ((((data ->> 'deviceId'::text))::uuid)::text = (data ->> 'deviceId'::text)) AND (((data ->> 'deviceId'::text))::uuid = subject_id) AND (jsonb_typeof((data -> 'keyId'::text)) = 'string'::text) AND ((((data ->> 'keyId'::text))::uuid)::text = (data ->> 'keyId'::text)) AND ((((data ->> 'anomalyClass'::text) = 'session-challenge-unbound'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-bound-to-device-key'::text) AND ((data ->> 'observed'::text) = 'challenge-not-bound-to-device-key'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-terminal'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-pending'::text) AND ((data ->> 'observed'::text) = 'challenge-terminal'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-expired'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-unexpired'::text) AND ((data ->> 'observed'::text) = 'challenge-expired'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-state-invalid'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-state-valid'::text) AND ((data ->> 'observed'::text) = 'challenge-state-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'proof-valid'::text) AND ((data ->> 'observed'::text) = 'proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-current-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'current-key-proof-valid'::text) AND ((data ->> 'observed'::text) = 'current-key-proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-proposed-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'proposed-key-proof-valid'::text) AND ((data ->> 'observed'::text) = 'proposed-key-proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-proofs-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'current-and-proposed-key-proofs-valid'::text) AND ((data ->> 'observed'::text) = 'current-and-proposed-key-proofs-invalid'::text))) AND ((data ->> 'disposition'::text) = ANY (ARRAY['refused'::text, 'tolerated'::text])) AND (((data ->> 'disposition'::text) <> 'tolerated'::text) OR ((data ->> 'anomalyClass'::text) = 'session-challenge-expired'::text)) AND ((((data ->> 'ceremony'::text) = 'device-session'::text) AND (jsonb_typeof((data -> 'challengeId'::text)) = 'string'::text) AND ((((data ->> 'challengeId'::text))::uuid)::text = (data ->> 'challengeId'::text)) AND ((data -> 'operationId'::text) = 'null'::jsonb)) OR (((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND ((data -> 'challengeId'::text) = 'null'::jsonb)))) OR ((event_type = 'device.retirement.completed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'retiredCount'::text) AND ((data - 'retiredCount'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'retiredCount'::text)) = 'number'::text) AND (((data ->> 'retiredCount'::text))::bigint > 0)) OR ((event_type = 'device.update-ring.assigned'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'ring'::text) AND ((data - 'ring'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'ring'::text)) = 'string'::text) AND ((data ->> 'ring'::text) = ANY (ARRAY['canary'::text, 'early'::text, 'broad'::text]))) OR ((event_type = 'diagnostics.levels.changed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['scope'::text, 'mutation'::text]) AND ((data - ARRAY['scope'::text, 'mutation'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'scope'::text)) = 'string'::text) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text])) AND ((((data ->> 'scope'::text) = 'fleet'::text) AND (subject_id IS NULL)) OR (((data ->> 'scope'::text) = ANY (ARRAY['device'::text, 'group'::text])) AND (subject_id IS NOT NULL)))) OR ((event_type = 'homebrew-inventory-observation-accepted'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'receiptId'::text, 'collectedAt'::text, 'acceptedAt'::text, 'projectionOutcome'::text]) AND ((data - ARRAY['schemaVersion'::text, 'receiptId'::text, 'collectedAt'::text, 'acceptedAt'::text, 'projectionOutcome'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'receiptId'::text)) = 'string'::text) AND (((data ->> 'receiptId'::text))::uuid IS NOT NULL) AND (jsonb_typeof((data -> 'collectedAt'::text)) = 'string'::text) AND (((data ->> 'collectedAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'acceptedAt'::text)) = 'string'::text) AND (((data ->> 'acceptedAt'::text))::timestamp with time zone = occurred_at) AND (jsonb_typeof((data -> 'projectionOutcome'::text)) = 'string'::text) AND ((data ->> 'projectionOutcome'::text) = ANY (ARRAY['baseline'::text, 'advanced-changed'::text, 'advanced-unchanged'::text, 'out-of-order'::text]))) OR ((event_type = ANY (ARRAY['homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['executionId'::text, 'outcome'::text]) AND ((data - ARRAY['executionId'::text, 'outcome'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'executionId'::text)) = 'string'::text) AND (((data ->> 'executionId'::text))::uuid IS NOT NULL) AND (jsonb_typeof((data -> 'outcome'::text)) = 'string'::text) AND (((event_type = 'homebrew.containment-violation'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['containment-breach'::text, 'containment-unknown'::text]))) OR ((event_type = 'homebrew.containment-recorded'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['policy-unavailable-or-corrupt'::text, 'target-denied'::text, 'prediction-unavailable-or-ambiguous'::text, 'predicted-member-denied'::text, 'pre-state-changed'::text, 'executed-contained'::text, 'executed-with-admitted-divergence'::text, 'execution-failed-contained'::text]))))) OR ((event_type = 'retention.maintenance.completed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'runId'::text, 'class'::text, 'cutoffAt'::text, 'affectedCount'::text, 'completedAt'::text]) AND ((data - ARRAY['schemaVersion'::text, 'runId'::text, 'class'::text, 'cutoffAt'::text, 'affectedCount'::text, 'completedAt'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'runId'::text)) = 'string'::text) AND ((((data ->> 'runId'::text))::uuid)::text = (data ->> 'runId'::text)) AND (jsonb_typeof((data -> 'class'::text)) = 'string'::text) AND ((data ->> 'class'::text) = ANY (ARRAY['raw-inventory-evidence'::text, 'normalized-inventory-history'::text, 'audit-events'::text, 'transient-auth-device-state'::text, 'ade-minimum-refusals'::text, 'command-output'::text, 'operation-delivery-attempts'::text, 'operations'::text])) AND (jsonb_typeof((data -> 'cutoffAt'::text)) = 'string'::text) AND ((data ->> 'cutoffAt'::text) ~ 'Z$'::text) AND (((data ->> 'cutoffAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'affectedCount'::text)) = 'number'::text) AND (((data ->> 'affectedCount'::text))::bigint >= 0) AND (jsonb_typeof((data -> 'completedAt'::text)) = 'string'::text) AND ((data ->> 'completedAt'::text) ~ 'Z$'::text) AND (((data ->> 'completedAt'::text))::timestamp with time zone = occurred_at) AND (((data ->> 'cutoffAt'::text))::timestamp with time zone <= ((data ->> 'completedAt'::text))::timestamp with time zone)) OR ((event_type = 'retention.policy.changed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'revision'::text) AND ((data - 'revision'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'revision'::text)) = 'number'::text) AND (((data ->> 'revision'::text))::numeric = trunc(((data ->> 'revision'::text))::numeric)) AND ((((data ->> 'revision'::text))::numeric >= (1)::numeric) AND (((data ->> 'revision'::text))::numeric <= '18446744073709551615'::numeric))) OR ((event_type = 'invitation.created'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'role'::text) AND ((data - 'role'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'role'::text)) = 'string'::text) AND ((data ->> 'role'::text) = ANY (ARRAY['owner'::text, 'admin'::text, 'operator'::text, 'auditor'::text]))) OR ((event_type = 'invitation.accepted'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['invitationId'::text, 'role'::text]) AND ((data - ARRAY['invitationId'::text, 'role'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'invitationId'::text)) = 'string'::text) AND ((((data ->> 'invitationId'::text))::uuid)::text = (data ->> 'invitationId'::text)) AND (jsonb_typeof((data -> 'role'::text)) = 'string'::text) AND ((data ->> 'role'::text) = ANY (ARRAY['owner'::text, 'admin'::text, 'operator'::text, 'auditor'::text]))) OR ((event_type = 'operation.schedule.materialized'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'operationId'::text) AND ((data - 'operationId'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text))) OR ((event_type = ANY (ARRAY['operation.schedule.failed'::text, 'operation.schedule.expired'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'reason'::text) AND ((data - 'reason'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND (((event_type = 'operation.schedule.failed'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['creator-authority-unavailable'::text, 'materialization-conflict'::text]))) OR ((event_type = 'operation.schedule.expired'::text) AND ((data ->> 'reason'::text) = 'window-expired'::text)))) OR ((event_type = 'operation.target.terminal'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['operationId'::text, 'targetState'::text, 'terminalDisposition'::text]) AND ((data - ARRAY['operationId'::text, 'targetState'::text, 'terminalDisposition'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND (jsonb_typeof((data -> 'targetState'::text)) = 'string'::text) AND ((data ->> 'targetState'::text) = ANY (ARRAY['cancelled'::text, 'expired'::text, 'succeeded'::text, 'failed'::text, 'target-authority-revoked'::text])) AND (jsonb_typeof((data -> 'terminalDisposition'::text)) = 'string'::text) AND ((data ->> 'terminalDisposition'::text) = ANY (ARRAY['attempts-exhausted'::text, 'authority-revoked'::text, 'authority-revoked-postcondition-unavailable'::text, 'cancelled'::text, 'expired'::text, 'failed'::text, 'lease-lost'::text, 'policy-changed'::text, 'policy-unavailable'::text, 'succeeded'::text]))) OR ((event_type = 'operation.target.dead-lettered'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['operationId'::text, 'deliveryAttemptId'::text, 'terminalDisposition'::text]) AND ((data - ARRAY['operationId'::text, 'deliveryAttemptId'::text, 'terminalDisposition'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND (jsonb_typeof((data -> 'deliveryAttemptId'::text)) = 'string'::text) AND ((((data ->> 'deliveryAttemptId'::text))::uuid)::text = (data ->> 'deliveryAttemptId'::text)) AND (jsonb_typeof((data -> 'terminalDisposition'::text)) = 'string'::text) AND ((data ->> 'terminalDisposition'::text) = 'attempts-exhausted'::text)) OR ((event_type = 'mdm.profile-removal.requested'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['payloadIdentifier'::text, 'commandUuid'::text]) AND ((data - ARRAY['payloadIdentifier'::text, 'commandUuid'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'payloadIdentifier'::text)) = 'string'::text) AND ((octet_length((data ->> 'payloadIdentifier'::text)) >= 1) AND (octet_length((data ->> 'payloadIdentifier'::text)) <= 1024)) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text))) OR ((event_type = 'mdm.enrolment.inactive'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'inactivityStartedAt'::text) AND ((data - 'inactivityStartedAt'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'inactivityStartedAt'::text)) = 'string'::text) AND ((data ->> 'inactivityStartedAt'::text) ~ 'Z$'::text) AND (((data ->> 'inactivityStartedAt'::text))::timestamp with time zone IS NOT NULL) AND (((data ->> 'inactivityStartedAt'::text))::timestamp with time zone <= occurred_at)) OR ((event_type = 'mdm.bootstrap-token.missing'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'missingSince'::text) AND ((data - 'missingSince'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'missingSince'::text)) = 'string'::text) AND ((data ->> 'missingSince'::text) ~ 'Z$'::text) AND (((data ->> 'missingSince'::text))::timestamp with time zone IS NOT NULL) AND (((data ->> 'missingSince'::text))::timestamp with time zone <= occurred_at)) OR ((event_type = 'mdm.push.routing-failure'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['topic'::text, 'tokenUpdateTally'::text]) AND ((data - ARRAY['topic'::text, 'tokenUpdateTally'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'topic'::text)) = 'string'::text) AND ((data ->> 'topic'::text) <> ''::text) AND (jsonb_typeof((data -> 'tokenUpdateTally'::text)) = 'number'::text) AND (((data ->> 'tokenUpdateTally'::text))::bigint >= 1)) OR ((event_type = ANY (ARRAY['mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['expiresAt'::text, 'cause'::text]) AND ((data - ARRAY['expiresAt'::text, 'cause'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'expiresAt'::text)) = 'string'::text) AND ((data ->> 'expiresAt'::text) ~ 'Z$'::text) AND (((data ->> 'expiresAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'cause'::text)) = 'string'::text) AND (((event_type = 'mdm.push-certificate.expiring'::text) AND ((data ->> 'cause'::text) = 'renewal-window'::text)) OR ((event_type = 'mdm.push-certificate.rejected'::text) AND ((data ->> 'cause'::text) = 'provider-rejected'::text)))))) OR ((event_type = 'mdm.declaration.saved'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'declarationId'::text, 'revisionId'::text, 'serverToken'::text]) AND ((data - ARRAY['schemaVersion'::text, 'declarationId'::text, 'revisionId'::text, 'serverToken'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'declarationId'::text)) = 'string'::text) AND ((((data ->> 'declarationId'::text))::uuid)::text = (data ->> 'declarationId'::text)) AND (((data ->> 'declarationId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'revisionId'::text)) = 'string'::text) AND ((((data ->> 'revisionId'::text))::uuid)::text = (data ->> 'revisionId'::text)) AND (((data ->> 'revisionId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'serverToken'::text)) = 'string'::text) AND ((data ->> 'serverToken'::text) ~ '^[0-9a-f]{64}$'::text)) IS TRUE)) OR ((event_type = ANY (ARRAY['mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text])) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'declarationId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'declarationId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'declarationId'::text)) = 'string'::text) AND ((((data ->> 'declarationId'::text))::uuid)::text = (data ->> 'declarationId'::text)) AND (((data ->> 'declarationId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid)) IS TRUE)) OR ((event_type = 'mdm.declarative.enablement-requested'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text, 'newlyEnabled'::text, 'irreversible'::text]) AND ((data - ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text, 'newlyEnabled'::text, 'irreversible'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text)) AND (((data ->> 'commandUuid'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'declarationsToken'::text)) = 'string'::text) AND ((data ->> 'declarationsToken'::text) ~ '^[0-9a-f]{64}$'::text) AND (jsonb_typeof((data -> 'newlyEnabled'::text)) = 'boolean'::text) AND ((data -> 'irreversible'::text) = 'true'::jsonb)) IS TRUE)) OR ((event_type = 'mdm.declarative.sync-requested'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text]) AND ((data - ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text)) AND (((data ->> 'commandUuid'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'declarationsToken'::text)) = 'string'::text) AND ((data ->> 'declarationsToken'::text) ~ '^[0-9a-f]{64}$'::text)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.minted'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'batchId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'batchId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'batchId'::text)) = 'string'::text) AND ((((data ->> 'batchId'::text))::uuid)::text = (data ->> 'batchId'::text)) AND (((data ->> 'batchId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.listed'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'resultCount'::text]) AND ((data - ARRAY['schemaVersion'::text, 'resultCount'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'resultCount'::text)) = 'number'::text) AND (((data ->> 'resultCount'::text))::numeric = trunc(((data ->> 'resultCount'::text))::numeric)) AND ((((data ->> 'resultCount'::text))::numeric >= (0)::numeric) AND (((data ->> 'resultCount'::text))::numeric <= (500)::numeric))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.revoked'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'priorState'::text]) AND ((data - ARRAY['schemaVersion'::text, 'priorState'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'priorState'::text)) = 'string'::text) AND ((data ->> 'priorState'::text) = ANY (ARRAY['active'::text, 'reserved'::text]))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.mint-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['authority-refused'::text, 'target-group-not-found'::text, 'target-group-unavailable'::text, 'expiry-refused'::text]))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.list-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((data -> 'reason'::text) = '"authority-refused"'::jsonb)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.revoke-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['authority-refused'::text, 'authorization-not-found'::text, 'terminal-state'::text]))) IS TRUE)))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text))
                END) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) END
) NOT VALID;

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_application_delivery_actor_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_application_delivery_actor_check CHECK (
    CASE
        WHEN event_type <> 'mdm.application.delivery-requested' THEN true
        WHEN jsonb_typeof(data) = 'object' THEN (
            actor_device_id IS NULL
            AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data ?& ARRAY['schemaVersion','deliveryId','purpose','route','bundleIdentifier','expectedVersion','packageSha256']
            AND data - ARRAY['schemaVersion','deliveryId','purpose','route','bundleIdentifier','expectedVersion','packageSha256','commandUuid','sessionId','agentCredentialId','actorKind'] = '{}'::jsonb
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'deliveryId') = 'string'
            AND (data->>'deliveryId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'deliveryId' <> '00000000-0000-0000-0000-000000000000'
            AND data->'purpose' IN ('"application"'::jsonb,'"agent"'::jsonb)
            AND jsonb_typeof(data->'bundleIdentifier') = 'string'
            AND octet_length(data->>'bundleIdentifier') BETWEEN 1 AND 255
            AND jsonb_typeof(data->'expectedVersion') = 'string'
            AND octet_length(data->>'expectedVersion') BETWEEN 1 AND 255
            AND jsonb_typeof(data->'packageSha256') = 'string'
            AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
            AND data->>'packageSha256' <> repeat('0', 64)
            AND CASE data->'route'
                WHEN '"command"'::jsonb THEN
                    jsonb_typeof(data->'commandUuid') = 'string'
                    AND (data->>'commandUuid') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'commandUuid' <> '00000000-0000-0000-0000-000000000000'
                WHEN '"declaration"'::jsonb THEN data->'purpose' = '"agent"'::jsonb AND NOT (data ? 'commandUuid')
                ELSE false
            END
            AND CASE
                WHEN data ? 'actorKind' THEN
                    actor_user_id IS NULL
                    AND NOT (data ?| ARRAY['sessionId','agentCredentialId'])
                    AND CASE data->'actorKind'
                        WHEN '"patcher-rollout"'::jsonb THEN
                            data->'purpose' = '"application"'::jsonb AND data->'route' = '"command"'::jsonb
                        WHEN '"catalogue-scheduler"'::jsonb THEN
                            data->'purpose' = '"application"'::jsonb AND data->'route' = '"command"'::jsonb
                        WHEN '"fresh-mac-sequence"'::jsonb THEN
                            data->'purpose' = '"agent"'::jsonb AND data->'route' = '"declaration"'::jsonb
                        ELSE false
                    END
                WHEN data ? 'sessionId' THEN
                    actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND NOT (data ? 'agentCredentialId')
                    AND jsonb_typeof(data->'sessionId') = 'string'
                    AND (data->>'sessionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'sessionId' <> '00000000-0000-0000-0000-000000000000'
                ELSE
                    actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                    AND jsonb_typeof(data->'agentCredentialId') = 'string'
                    AND (data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'agentCredentialId' <> '00000000-0000-0000-0000-000000000000'
            END
        ) IS TRUE
        ELSE false
    END
) NOT VALID;

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_delivery_authority_check CHECK (
    CASE WHEN NOT (event_type IN (
    'mdm.app-configuration.saved',
    'mdm.app-configuration.assigned',
    'mdm.app-configuration.withdrawn',
    'mdm.app-configuration.delivery',
    'device.reader-pair.confirmed',
    'device.reader-pair.activated',
    'device.reader-pair.withdrawn')) THEN true
    WHEN jsonb_typeof(data) <> 'object' THEN false
    ELSE (data->'schemaVersion'='1'::jsonb
        AND (subject_id IS NULL)=(event_type='mdm.app-configuration.saved')
        AND (subject_id IS NULL OR subject_id <> '00000000-0000-0000-0000-000000000000'::uuid)
        AND CASE event_type
            WHEN 'device.reader-pair.activated' THEN actor_user_id IS NULL AND actor_device_id::text=data->>'deviceId'
            WHEN 'mdm.app-configuration.delivery' THEN actor_user_id IS NULL AND actor_device_id IS NULL
            ELSE actor_user_id IS NOT NULL AND actor_device_id IS NULL
                AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
                AND (data ? 'agentUseId') = (event_type LIKE 'mdm.app-configuration.%' AND data ? 'agentCredentialId')
        END
        AND (NOT data ? 'sessionId' OR (jsonb_typeof(data->'sessionId')='string'
            AND (data->>'sessionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'sessionId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'agentCredentialId' OR (jsonb_typeof(data->'agentCredentialId')='string'
            AND (data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'agentCredentialId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'agentUseId' OR (jsonb_typeof(data->'agentUseId')='string'
            AND (data->>'agentUseId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'agentUseId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'targetId' OR (jsonb_typeof(data->'targetId')='string'
            AND (data->>'targetId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'targetId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'intentId' OR (jsonb_typeof(data->'intentId')='string'
            AND (data->>'intentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'intentId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'authenticationGeneration' OR (jsonb_typeof(data->'authenticationGeneration')='string'
            AND (data->>'authenticationGeneration') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'authenticationGeneration' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'queueId' OR (jsonb_typeof(data->'queueId')='string'
            AND (data->>'queueId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'queueId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'occurrenceId' OR (jsonb_typeof(data->'occurrenceId')='string'
            AND (data->>'occurrenceId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'occurrenceId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'approvalReceiptId' OR (jsonb_typeof(data->'approvalReceiptId')='string'
            AND (data->>'approvalReceiptId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'approvalReceiptId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'deviceId' OR (jsonb_typeof(data->'deviceId')='string'
            AND (data->>'deviceId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'deviceId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'enrolmentId' OR (jsonb_typeof(data->'enrolmentId')='string'
            AND (data->>'enrolmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'enrolmentId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'assignmentId' OR (jsonb_typeof(data->'assignmentId')='string'
            AND (data->>'assignmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'assignmentId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'applyActionId' OR (jsonb_typeof(data->'applyActionId')='string'
            AND (data->>'applyActionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'applyActionId' <> '00000000-0000-0000-0000-000000000000'))
        AND (NOT data ? 'challengeId' OR (jsonb_typeof(data->'challengeId')='string'
            AND (data->>'challengeId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'challengeId' <> '00000000-0000-0000-0000-000000000000'))
        AND CASE WHEN event_type LIKE 'mdm.app-configuration.%' THEN
            jsonb_typeof(data->'bundleIdentifier')='string' AND octet_length(data->>'bundleIdentifier')<=255
            AND (data->>'bundleIdentifier') COLLATE "C" ~ '^[A-Za-z0-9-]+([.][A-Za-z0-9-]+)+$'
        ELSE true END
        AND CASE WHEN event_type IN ('mdm.app-configuration.saved','mdm.app-configuration.delivery') THEN
            (event_type='mdm.app-configuration.delivery' AND data->'revision'='null'::jsonb)
            OR (jsonb_typeof(data->'revision')='number' AND (data->>'revision') COLLATE "C" ~ '^[1-9][0-9]*$'
                AND data->'revision'<='9223372036854775807'::jsonb)
        ELSE true END
        AND CASE
        WHEN event_type IN ('mdm.app-configuration.saved') THEN
            data ?& ARRAY['schemaVersion', 'bundleIdentifier', 'revision']
            AND data - ARRAY['schemaVersion', 'bundleIdentifier', 'revision', 'sessionId', 'agentCredentialId', 'agentUseId'] = '{}'::jsonb
        WHEN event_type IN ('mdm.app-configuration.assigned','mdm.app-configuration.withdrawn') THEN
            data ?& ARRAY['schemaVersion', 'bundleIdentifier', 'targetKind', 'targetId']
            AND data - ARRAY['schemaVersion', 'bundleIdentifier', 'targetKind', 'targetId', 'sessionId', 'agentCredentialId', 'agentUseId'] = '{}'::jsonb
            AND data->>'targetKind' IN ('group','enrolment')
        WHEN event_type IN ('mdm.app-configuration.delivery') THEN
            data ?& ARRAY['schemaVersion', 'bundleIdentifier', 'revision', 'authenticationGeneration', 'intentId', 'outcome']
            AND data - ARRAY['schemaVersion', 'bundleIdentifier', 'revision', 'authenticationGeneration', 'intentId', 'outcome', 'queueId'] = '{}'::jsonb
            AND data->>'outcome' IN ('queued','acknowledged','failed','declarative-conflict')
            AND (data ? 'queueId')=(data->>'outcome'<>'declarative-conflict')
        WHEN event_type IN ('device.reader-pair.confirmed') THEN
            data ?& ARRAY['schemaVersion', 'occurrenceId', 'approvalReceiptId', 'deviceId', 'enrolmentId', 'authenticationGeneration', 'assignmentId', 'assignmentGeneration', 'applyActionId']
            AND data - ARRAY['schemaVersion', 'occurrenceId', 'approvalReceiptId', 'deviceId', 'enrolmentId', 'authenticationGeneration', 'assignmentId', 'assignmentGeneration', 'applyActionId', 'sessionId', 'agentCredentialId'] = '{}'::jsonb
            AND jsonb_typeof(data->'assignmentGeneration')='number'
            AND (data->>'assignmentGeneration') COLLATE "C" ~ '^[1-9][0-9]*$'
            AND data->'assignmentGeneration'<='9223372036854775807'::jsonb
        WHEN event_type IN ('device.reader-pair.activated') THEN
            data ?& ARRAY['schemaVersion', 'occurrenceId', 'approvalReceiptId', 'deviceId', 'enrolmentId', 'authenticationGeneration', 'challengeId']
            AND data - ARRAY['schemaVersion', 'occurrenceId', 'approvalReceiptId', 'deviceId', 'enrolmentId', 'authenticationGeneration', 'challengeId'] = '{}'::jsonb
        WHEN event_type IN ('device.reader-pair.withdrawn') THEN
            data ?& ARRAY['schemaVersion', 'occurrenceId', 'approvalReceiptId', 'deviceId', 'phase']
            AND data - ARRAY['schemaVersion', 'occurrenceId', 'approvalReceiptId', 'deviceId', 'phase', 'sessionId', 'agentCredentialId'] = '{}'::jsonb
            AND data->>'phase' IN ('staged','active')
        ELSE false END
    ) IS TRUE END
) NOT VALID;

-- The reviewed build (version-build) is not the dotted installer version.
-- The earlier dotted editor rows keep their original meaning and no binding.
ALTER TABLE public.third_party_patcher_profile_revisions
    DROP CONSTRAINT third_party_patcher_profile_revisions_catalogue_release_check,
    ADD CONSTRAINT patcher_profile_revisions_release CHECK (
        length(catalogue_release)<=32 AND catalogue_release COLLATE "C" ~ '^[0-9]+([.][0-9]+){1,3}(-[0-9]+)?$');
ALTER TABLE public.third_party_patcher_profile_publications
    DROP CONSTRAINT third_party_patcher_profile_publication_catalogue_release_check,
    ADD CONSTRAINT patcher_profile_publications_release CHECK (
        length(catalogue_release)<=32 AND catalogue_release COLLATE "C" ~ '^[0-9]+([.][0-9]+){1,3}(-[0-9]+)?$');
ALTER TABLE public.third_party_patcher_enrolment_states
    DROP CONSTRAINT third_party_patcher_enrolment_s_desired_catalogue_release_check,
    ADD CONSTRAINT patcher_enrolment_states_release CHECK (
        length(desired_catalogue_release)<=32 AND desired_catalogue_release COLLATE "C" ~ '^[0-9]+([.][0-9]+){1,3}(-[0-9]+)?$');
ALTER TABLE public.third_party_patcher_enrolment_title_claims
    DROP CONSTRAINT third_party_patcher_enrolment_title_cla_catalogue_release_check,
    ADD CONSTRAINT patcher_enrolment_title_claims_release CHECK (
        length(catalogue_release)<=32 AND catalogue_release COLLATE "C" ~ '^[0-9]+([.][0-9]+){1,3}(-[0-9]+)?$');

ALTER TABLE public.third_party_patcher_profile_publications
    ADD COLUMN reviewed_content_sha256 bytea,
    ADD COLUMN installer_revision_id uuid REFERENCES public.mdm_package_catalogue_revisions(id),
    ADD COLUMN labels_sha256 bytea,
    ADD CONSTRAINT patcher_publication_binding CHECK (CASE WHEN position('-' IN catalogue_release)>0 THEN
        (octet_length(reviewed_content_sha256)=32 AND installer_revision_id IS NOT NULL AND octet_length(labels_sha256)=32) IS TRUE
        ELSE num_nonnulls(reviewed_content_sha256,installer_revision_id,labels_sha256)=0 END);

-- Preview-only consent lacks a reviewed label payload. It remains visible and
-- withdrawable but cannot authorise delivery. A renewed review explicitly pins
-- the label bytes and each selected companion (NULL means not selected).
ALTER TABLE public.third_party_patcher_rollout_assignments
    ADD COLUMN reviewed_labels_sha256 bytea,
    ADD COLUMN reviewed_service_management_sha256 bytea,
    ADD COLUMN reviewed_notifications_sha256 bytea,
    ADD COLUMN reviewed_access_sha256 bytea,
    ADD CONSTRAINT patcher_reviewed_payloads CHECK (CASE WHEN reviewed_labels_sha256 IS NULL THEN
        num_nonnulls(reviewed_service_management_sha256,reviewed_notifications_sha256,reviewed_access_sha256)=0
    ELSE effect='include' AND reviewed_content_sha256 IS NOT NULL AND octet_length(reviewed_labels_sha256)=32
        AND (reviewed_service_management_sha256 IS NULL OR octet_length(reviewed_service_management_sha256)=32)
        AND (reviewed_notifications_sha256 IS NULL OR octet_length(reviewed_notifications_sha256)=32)
        AND (reviewed_access_sha256 IS NULL OR octet_length(reviewed_access_sha256)=32) END);

-- Consent stays immutable, with publication NULL. A publication is usable
-- only for matching consent; it does not change the editor's old revisions.
CREATE FUNCTION public.guard_reviewed_publication() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.third_party_patcher_profile_revisions v
        JOIN public.mdm_package_catalogue_revisions r ON r.id=NEW.installer_revision_id
        JOIN public.mdm_package_catalogue_items i ON i.id=r.item_id
        JOIN public.third_party_patcher_rollout_assignments a ON a.reviewed_content_sha256=NEW.reviewed_content_sha256
        WHERE v.revision=NEW.revision AND v.catalogue_release=NEW.catalogue_release
          AND r.approved_at IS NOT NULL AND r.retired_at IS NULL AND i.retired_at IS NULL
          AND r.signer_team_id=i.publisher_team_id AND i.target_version_field='CFBundleVersion'
          AND r.installer_version=replace(NEW.catalogue_release,'-','.') AND r.target_version=split_part(NEW.catalogue_release,'-',2)
          AND a.withdrawn_at IS NULL AND a.reviewed_release=NEW.catalogue_release
          AND a.reviewed_labels_sha256=NEW.labels_sha256
          AND a.reviewed_service_management_sha256 IS NOT DISTINCT FROM sha256(NEW.service_management_profile)
          AND a.reviewed_notifications_sha256 IS NOT DISTINCT FROM sha256(NEW.notifications_profile)
          AND a.reviewed_access_sha256 IS NOT DISTINCT FROM sha256(NEW.access_profile)
          AND a.reviewed_installer_sha256=r.package_sha256 AND a.reviewed_preferences_sha256=sha256(NEW.preferences_profile)) THEN
        RAISE EXCEPTION 'publication does not match reviewed installer and preferences' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_reviewed_publication() FROM PUBLIC;
CREATE TRIGGER reviewed_publication BEFORE INSERT ON public.third_party_patcher_profile_publications
    FOR EACH ROW WHEN (NEW.installer_revision_id IS NOT NULL) EXECUTE FUNCTION public.guard_reviewed_publication();

-- The approved revision is reached through the append-only publication.
-- This is not a standing, self-service or one-off catalogue request.
ALTER TABLE public.mdm_enterprise_application_deliveries
    ADD COLUMN patcher_publication bigint REFERENCES public.third_party_patcher_profile_publications(publication),
    ADD COLUMN patcher_generation uuid,
    ADD COLUMN patcher_assignment_id uuid,
    ADD CONSTRAINT patcher_delivery_binding CHECK (num_nonnulls(patcher_publication,patcher_generation,patcher_assignment_id) IN (0,3)),
    ADD CONSTRAINT patcher_delivery_identity UNIQUE(id,enrolment_id,patcher_generation,patcher_publication);

CREATE FUNCTION public.guard_patcher_delivery() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.requested_by_user_id IS NOT NULL OR NEW.verification_state<>'pending'
        OR NEW.patcher_generation='00000000-0000-0000-0000-000000000000'::uuid OR NOT EXISTS (
        SELECT 1 FROM public.third_party_patcher_profile_publications p
        JOIN public.mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id
        JOIN public.mdm_package_catalogue_items i ON i.id=r.item_id
        JOIN public.third_party_patcher_rollout_assignments a ON a.id=NEW.patcher_assignment_id
        JOIN public.mdm_enrolments e ON e.id=NEW.enrolment_id
        JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id
        WHERE p.publication=NEW.patcher_publication AND r.approved_at IS NOT NULL AND r.retired_at IS NULL AND i.retired_at IS NULL
          AND r.package_sha256=NEW.package_sha256 AND r.package_size=NEW.package_size AND r.target_version=NEW.expected_version
          AND i.target_bundle_identifier=NEW.bundle_identifier AND a.reviewed_content_sha256=p.reviewed_content_sha256
          AND a.reviewed_installer_sha256=r.package_sha256 AND a.reviewed_release=p.catalogue_release
          AND a.reviewed_preferences_sha256=sha256(p.preferences_profile) AND a.withdrawn_at IS NULL
          AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
          AND d.platform='macos' AND d.authentication_generation=NEW.patcher_generation) THEN
        RAISE EXCEPTION 'patcher delivery is not bound to live consent and installer' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_patcher_delivery() FROM PUBLIC;
CREATE TRIGGER patcher_delivery BEFORE INSERT ON public.mdm_enterprise_application_deliveries
    FOR EACH ROW WHEN (NEW.patcher_publication IS NOT NULL) EXECUTE FUNCTION public.guard_patcher_delivery();

-- Independent observations. A legacy sample, an empty pending list or a
-- profile acknowledgement alone is never a positive drain observation.
ALTER TABLE public.third_party_patcher_status_receipts
    ADD COLUMN installer_delivery_id uuid,
    ADD COLUMN publication bigint,
    ADD COLUMN installer_sha256 bytea,
    ADD COLUMN labels_sha256 bytea,
    ADD COLUMN service_management_sha256 bytea,
    ADD COLUMN notifications_sha256 bytea,
    ADD COLUMN access_sha256 bytea,
    ADD COLUMN work_drained boolean,
    ADD CONSTRAINT patcher_observation_delivery FOREIGN KEY (installer_delivery_id,enrolment_id,authentication_generation,publication)
        REFERENCES public.mdm_enterprise_application_deliveries(id,enrolment_id,patcher_generation,patcher_publication),
    ADD CONSTRAINT patcher_observation_binding CHECK (CASE WHEN installer_delivery_id IS NULL THEN
        num_nonnulls(publication,installer_sha256,labels_sha256,service_management_sha256,notifications_sha256,access_sha256,work_drained)=0
    ELSE (publication IS NOT NULL AND octet_length(installer_sha256)=32 AND octet_length(labels_sha256)=32
        AND preferences_digest IS NOT NULL AND work_drained IS NOT NULL AND app_version IS NOT NULL
        AND (service_management_sha256 IS NULL OR octet_length(service_management_sha256)=32)
        AND (notifications_sha256 IS NULL OR octet_length(notifications_sha256)=32)
        AND (access_sha256 IS NULL OR octet_length(access_sha256)=32)
        AND (NOT work_drained OR (reported_state='disabled' AND NOT helper_running AND pending_count=0 AND pending_labels='[]'::jsonb
            AND oldest_pending_since IS NULL AND compliance_status NOT IN ('pending','deadline-approaching','overdue')))) IS TRUE END);

-- Keep the original installation on the claim, independent of the mutable
-- desired head. A reservation holds the route but is not an active grant.
ALTER TABLE public.third_party_patcher_enrolment_title_claims
    ADD COLUMN installer_delivery_id uuid,
    ADD CONSTRAINT patcher_claim_delivery FOREIGN KEY (installer_delivery_id,enrolment_id,authentication_generation,publication)
        REFERENCES public.mdm_enterprise_application_deliveries(id,enrolment_id,patcher_generation,patcher_publication),
    ADD CONSTRAINT patcher_claim_binding CHECK (CASE WHEN position('-' IN catalogue_release)>0 THEN
        installer_delivery_id IS NOT NULL AND install_mode='update' AND expected_target_version IS NOT NULL
        AND btrim(expected_target_version)<>'' ELSE installer_delivery_id IS NULL AND state<>'reserved' END),
    DROP CONSTRAINT third_party_patcher_enrolment_title_claims_state_check,
    DROP CONSTRAINT third_party_patcher_title_claims_state_check,
    ADD CONSTRAINT third_party_patcher_title_claims_state_check CHECK (
        (state IN ('reserved','active') AND stop_requested_at IS NULL AND released_at IS NULL
            AND release_reason IS NULL AND released_by_status_receipt_id IS NULL)
        OR (state='stopping' AND stop_requested_at>=claimed_at AND stop_requested_at IS NOT NULL
            AND released_at IS NULL AND release_reason IS NULL AND released_by_status_receipt_id IS NULL)
        OR (state='released' AND released_at IS NOT NULL AND released_at>=claimed_at
            AND (stop_requested_at IS NULL OR released_at>=stop_requested_at) AND release_reason IS NOT NULL));
DROP INDEX public.third_party_patcher_title_claims_live_key;
CREATE UNIQUE INDEX third_party_patcher_title_claims_live_key
    ON public.third_party_patcher_enrolment_title_claims(enrolment_id,item_id) WHERE state IN ('reserved','active','stopping');

CREATE OR REPLACE FUNCTION public.refuse_catalogue_patcher_change_with_active_claims() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.third_party_patcher_enrolment_title_claims claim
        WHERE claim.item_id=NEW.id AND claim.state IN ('reserved','active','stopping')) THEN
        RAISE EXCEPTION 'catalogue item still has live patcher claims'
            USING ERRCODE='23514', CONSTRAINT='mdm_package_catalogue_items_patcher_claims_active_check';
    END IF;
    RETURN NEW;
END;
$$;

-- One effective-consent check at each admission. As in the live resolver,
-- include direct, agentless and unambiguously correlated group memberships.
-- An exclusion, an old preview or a differing review blocks all includes.
-- The writer must hold the lifecycle and assignment locks across admission.
CREATE FUNCTION public.guard_effective_patcher_consent() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    selected uuid;
    issued bigint;
BEGIN
    IF TG_TABLE_NAME='mdm_enterprise_application_deliveries' THEN
        selected := NEW.patcher_assignment_id;
        issued := NEW.patcher_publication;
    ELSE
        SELECT d.patcher_assignment_id,d.patcher_publication INTO selected,issued
        FROM public.mdm_enterprise_application_deliveries d WHERE d.id=NEW.installer_delivery_id;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.runtime_settings WHERE key='mdm.appAutoPatch.rolloutOptIn' AND value='true'::jsonb)
       OR NOT EXISTS (
        WITH target AS (
            SELECT e.id,e.device_channel_id FROM public.mdm_enrolments e
            WHERE e.id=NEW.enrolment_id AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
              AND NOT EXISTS (SELECT 1 FROM public.mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
        ), memberships AS (
            SELECT g.id FROM target t JOIN public.device_group_enrolment_memberships m ON m.enrolment_id=t.id
            JOIN public.device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
            UNION
            SELECT g.id FROM target t JOIN public.mdm_agent_device_correlations c ON c.device_channel_id=t.device_channel_id AND c.status='verified'
            JOIN public.managed_endpoints ep ON ep.id=c.agent_device_id AND ep.status='active'
            JOIN public.device_group_memberships m ON m.endpoint_id=ep.id
            JOIN public.device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
            WHERE NOT EXISTS (SELECT 1 FROM public.mdm_agent_device_correlations other
                WHERE other.agent_device_id=ep.id AND other.id<>c.id AND other.status IN ('verified','high'))
        ), covered AS (
            SELECT a.* FROM public.third_party_patcher_rollout_assignments a CROSS JOIN target t
            WHERE a.withdrawn_at IS NULL AND (a.enrolment_id=t.id OR a.group_id IN (SELECT id FROM memberships))
        )
        SELECT 1 FROM covered a JOIN public.third_party_patcher_profile_publications p ON p.publication=issued
        JOIN public.mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
        JOIN public.mdm_package_catalogue_items i ON i.id=r.item_id AND i.retired_at IS NULL
        WHERE a.id=selected AND a.effect='include' AND a.reviewed_content_sha256=p.reviewed_content_sha256
          AND a.reviewed_release=p.catalogue_release AND a.reviewed_installer_sha256=r.package_sha256
          AND a.reviewed_preferences_sha256=sha256(p.preferences_profile) AND a.reviewed_labels_sha256=p.labels_sha256
          AND a.reviewed_service_management_sha256 IS NOT DISTINCT FROM sha256(p.service_management_profile)
          AND a.reviewed_notifications_sha256 IS NOT DISTINCT FROM sha256(p.notifications_profile)
          AND a.reviewed_access_sha256 IS NOT DISTINCT FROM sha256(p.access_profile)
          AND NOT EXISTS (SELECT 1 FROM covered b WHERE b.effect='exclude' OR
              (b.reviewed_content_sha256,b.reviewed_release,b.reviewed_installer_sha256,b.reviewed_preferences_sha256,
               b.reviewed_labels_sha256,b.reviewed_service_management_sha256,b.reviewed_notifications_sha256,b.reviewed_access_sha256,
               b.reviewed_titles,b.ignore_external_drives) IS DISTINCT FROM
              (a.reviewed_content_sha256,a.reviewed_release,a.reviewed_installer_sha256,a.reviewed_preferences_sha256,
               a.reviewed_labels_sha256,a.reviewed_service_management_sha256,a.reviewed_notifications_sha256,a.reviewed_access_sha256,
               a.reviewed_titles,a.ignore_external_drives))
          AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(a.reviewed_titles) title WHERE NOT EXISTS (
              SELECT 1 FROM public.mdm_package_catalogue_items item WHERE item.id=(title->>'itemId')::uuid
                AND item.retired_at IS NULL AND item.delivery_route='patcher' AND item.patcher_label=title->>'patcherLabel'
                AND item.target_bundle_identifier=title->>'targetBundleIdentifier' AND item.publisher_team_id=title->>'publisherTeamId'
                AND title->>'install'='update'))
    ) THEN
        RAISE EXCEPTION 'no uncontested effective patcher consent' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_effective_patcher_consent() FROM PUBLIC;
CREATE TRIGGER effective_patcher_delivery BEFORE INSERT ON public.mdm_enterprise_application_deliveries
    FOR EACH ROW WHEN (NEW.patcher_publication IS NOT NULL) EXECUTE FUNCTION public.guard_effective_patcher_consent();
CREATE TRIGGER effective_patcher_claim BEFORE INSERT OR UPDATE ON public.third_party_patcher_enrolment_title_claims
    FOR EACH ROW WHEN (NEW.installer_delivery_id IS NOT NULL AND NEW.state IN ('reserved','active'))
    EXECUTE FUNCTION public.guard_effective_patcher_consent();

-- A hold is exclusive by canonical bundle as well as catalogue item. The
-- caller still serialises native and store work with the lifecycle lock.
ALTER TABLE public.third_party_patcher_enrolment_title_claims ADD COLUMN held_bundle text;
CREATE UNIQUE INDEX patcher_held_bundle ON public.third_party_patcher_enrolment_title_claims(enrolment_id,held_bundle)
    WHERE held_bundle IS NOT NULL AND state IN ('reserved','active','stopping');

CREATE FUNCTION public.guard_reviewed_claim() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        SELECT lower(i.target_bundle_identifier COLLATE "C") INTO NEW.held_bundle
        FROM public.mdm_package_catalogue_items i
        JOIN public.mdm_enterprise_application_deliveries d ON d.id=NEW.installer_delivery_id
        JOIN public.third_party_patcher_profile_publications p ON p.publication=d.patcher_publication
        JOIN public.third_party_patcher_rollout_assignments a ON a.id=d.patcher_assignment_id
        JOIN public.mdm_enrolments e ON e.id=NEW.enrolment_id
        JOIN public.mdm_devices m ON m.device_channel_id=e.device_channel_id
        WHERE i.id=NEW.item_id AND p.catalogue_release=NEW.catalogue_release AND a.withdrawn_at IS NULL
          AND e.enabled AND NOT e.checked_out AND m.authentication_generation=NEW.authentication_generation
          AND a.reviewed_titles @> jsonb_build_array(jsonb_build_object('itemId',i.id,'patcherLabel',NEW.patcher_label,
            'targetBundleIdentifier',i.target_bundle_identifier,'publisherTeamId',i.publisher_team_id,'install','update'));
        IF NEW.held_bundle IS NULL OR NEW.state<>'reserved' THEN
            RAISE EXCEPTION 'reviewed title must start with a matching reservation' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.state IN ('reserved','active') AND NEW.state='stopping' THEN RETURN NEW; END IF;
    IF NEW.state='released' AND NEW.release_reason='enrolment-reset' AND EXISTS (
        SELECT 1 FROM public.mdm_enrolments e JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id
        WHERE e.id=NEW.enrolment_id AND (e.checked_out OR d.authentication_generation<>NEW.authentication_generation)) THEN
        RETURN NEW;
    END IF;
    -- A new head or a different installer cannot vouch for the old one.
    IF NOT EXISTS (
        SELECT 1 FROM public.third_party_patcher_enrolment_states s
        JOIN public.third_party_patcher_status_receipts r ON r.id=s.latest_status_receipt_id
        JOIN public.mdm_enterprise_application_deliveries d ON d.id=r.installer_delivery_id
        JOIN public.third_party_patcher_profile_publications p ON p.publication=r.publication
        JOIN public.mdm_enrolments e ON e.id=s.enrolment_id
        JOIN public.mdm_devices m ON m.device_channel_id=e.device_channel_id
        JOIN public.mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id AND c.status='verified'
        JOIN public.managed_endpoints ep ON ep.id=c.agent_device_id AND ep.status='active' AND ep.platform='macos'
        WHERE s.enrolment_id=NEW.enrolment_id AND s.authentication_generation=NEW.authentication_generation
          AND e.user_channel_id IS NULL
          AND NOT EXISTS (SELECT 1 FROM public.mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_device_correlations other
              WHERE other.agent_device_id=ep.id AND other.id<>c.id AND other.status IN ('high','verified'))
          AND m.authentication_generation=s.authentication_generation AND e.enabled AND NOT e.checked_out
          AND r.endpoint_id=c.agent_device_id AND r.correlation_id=c.id AND r.correlation_epoch=coalesce(c.authority_epoch,c.id)
          AND d.id=NEW.installer_delivery_id AND d.verification_state='installed' AND d.verified_at<=r.observed_at
          AND r.installer_sha256=d.package_sha256 AND r.app_version=d.expected_version AND r.labels_sha256=p.labels_sha256
          -- Match the existing patcher report reader's one-hour freshness window.
          AND r.observed_at>=NEW.claimed_at AND r.observed_at>=clock_timestamp()-interval '1 hour'
          AND r.received_at<=clock_timestamp()
          AND NOT EXISTS (SELECT 1 FROM public.third_party_patcher_status_receipts later
              WHERE later.enrolment_id=r.enrolment_id AND later.authentication_generation=r.authentication_generation
                AND later.id<>r.id AND later.observed_at>=r.observed_at)
          AND CASE WHEN OLD.state='reserved' AND NEW.state='active' THEN
              s.custody='managed' AND s.decision_state='eligible' AND s.installer_delivery_id=d.id AND s.desired_publication=p.publication
              AND s.observed_installation='managed' AND s.installation_verified_at<=r.observed_at
              AND s.profiles_acknowledged_at<=r.observed_at AND s.preferences_acked_sha256=r.preferences_digest
              AND s.desired_installer_sha256=d.package_sha256 AND s.desired_catalogue_release=p.catalogue_release
              AND s.desired_preferences_sha256=r.preferences_digest AND r.preferences_digest=sha256(p.preferences_profile)
              AND s.service_management_acked_sha256 IS NOT DISTINCT FROM r.service_management_sha256
              AND s.notifications_acked_sha256 IS NOT DISTINCT FROM r.notifications_sha256
              AND s.access_acked_sha256 IS NOT DISTINCT FROM r.access_sha256
              AND r.service_management_sha256 IS NOT DISTINCT FROM sha256(p.service_management_profile)
              AND r.notifications_sha256 IS NOT DISTINCT FROM sha256(p.notifications_profile)
              AND r.access_sha256 IS NOT DISTINCT FROM sha256(p.access_profile)
              AND r.reported_state='enabled' AND r.helper_running
              AND s.desired_service_management_sha256 IS NOT DISTINCT FROM r.service_management_sha256
              AND s.desired_notifications_sha256 IS NOT DISTINCT FROM r.notifications_sha256
              AND s.desired_access_sha256 IS NOT DISTINCT FROM r.access_sha256
              -- Every selected profile needs its current owned installation. Labels
              -- have no command pointer on the head, so resolve by publication and
              -- exact bytes. The summary time is the last apply acknowledgement.
              AND (SELECT bool_and(applied.acked_at IS NOT NULL) AND max(applied.acked_at)=s.profiles_acknowledged_at
                  FROM (VALUES (s.preferences_command_id,r.preferences_digest,false),
                               (s.service_management_command_id,r.service_management_sha256,false),
                               (s.notifications_command_id,r.notifications_sha256,false),
                               (s.access_command_id,r.access_sha256,false),
                               (NULL::uuid,r.labels_sha256,true)) AS required(command_id,digest,labels)
                  CROSS JOIN LATERAL (
                      SELECT max(result.received_at) AS acked_at FROM public.mdm_commands cmd
                      JOIN public.mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=e.id
                      JOIN public.mdm_command_results result ON result.queue_id=q.id AND result.command_id=cmd.id AND result.enrolment_id=e.id
                      JOIN public.mdm_profile_command_ownership o ON o.queue_id=q.id AND o.command_uuid=cmd.command_uuid
                      JOIN public.mdm_profile_assignments a ON a.id=o.assignment_id AND a.generation=o.generation AND a.enrolment_id=e.id
                      JOIN public.mdm_profile_intent_receipts intent ON intent.id=a.authority_receipt_id AND intent.assignment_id=a.id
                          AND intent.generation=a.generation AND intent.desired_profile_id=o.profile_id
                      JOIN public.mdm_profile_route_actions x ON x.id=o.action_id AND x.assignment_id=a.id AND x.generation=a.generation
                          AND x.profile_id=o.profile_id AND x.action='install' AND x.state='acknowledged'
                      JOIN public.mdm_profiles profile ON profile.id=o.profile_id AND profile.source='patcher_publication'
                      JOIN public.mdm_activation_lock_authentications auth ON auth.device_channel_id=e.device_channel_id
                          AND auth.authentication_generation=s.authentication_generation
                      WHERE (required.labels OR cmd.id=required.command_id) AND cmd.request_type='InstallProfile'
                        AND q.state='acknowledged' AND q.sent_at>=auth.authenticated_at AND q.sent_at>=p.published_at
                        AND q.sent_at>=NEW.claimed_at AND q.sent_at>=x.created_at
                        AND result.status='Acknowledged' AND result.received_at>=q.sent_at
                        AND a.owner='patcher' AND a.desired_present AND a.desired_profile_id=profile.id AND a.profile_identifier=profile.profile_identifier
                        AND a.effective_profile_id=profile.id AND a.effective_route='imperative' AND a.transition_state='effective'
                        AND intent.authority='patcher_rollout' AND intent.patcher_publication=NEW.publication
                        AND profile.raw_sha256=required.digest AND sha256(profile.raw_profile)=required.digest
                  ) applied WHERE required.digest IS NOT NULL)
          WHEN OLD.state='stopping' AND NEW.state='released' AND NEW.release_reason='status-confirmed' THEN
              s.custody='stopping' AND r.id=NEW.released_by_status_receipt_id AND r.reported_state='disabled' AND r.work_drained
              AND r.observed_at>OLD.stop_requested_at AND r.observed_at>s.stop_requested_at AND NEW.released_at>=r.received_at
              AND s.stop_profile_sha256=r.preferences_digest AND s.stop_profile_acknowledged_at>=s.stop_requested_at
              AND s.stop_profile_acknowledged_at<=r.observed_at
              AND EXISTS (SELECT 1 FROM public.mdm_commands cmd
                  JOIN public.mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=e.id
                  JOIN public.mdm_command_results result ON result.queue_id=q.id AND result.command_id=cmd.id AND result.enrolment_id=e.id
                  JOIN public.mdm_profile_command_ownership o ON o.queue_id=q.id AND o.command_uuid=cmd.command_uuid
                  JOIN public.mdm_profile_assignments a ON a.id=o.assignment_id AND a.generation=o.generation AND a.enrolment_id=e.id
                  JOIN public.mdm_profile_intent_receipts intent ON intent.id=a.authority_receipt_id AND intent.assignment_id=a.id
                      AND intent.generation=a.generation AND intent.desired_profile_id=o.profile_id
                  JOIN public.mdm_profile_route_actions x ON x.id=o.action_id AND x.assignment_id=a.id AND x.generation=a.generation
                      AND x.profile_id=o.profile_id AND x.action='install' AND x.state='acknowledged'
                  JOIN public.mdm_profiles profile ON profile.id=o.profile_id AND profile.source='patcher_publication'
                  -- Only the stop is current. Prove the earlier install on this
                  -- same assignment from its own receipt, action and result.
                  JOIN public.mdm_commands pc ON pc.id=s.preferences_command_id AND pc.request_type='InstallProfile'
                  JOIN public.mdm_enrolment_queue pq ON pq.command_id=pc.id AND pq.enrolment_id=e.id AND pq.state='acknowledged'
                  JOIN public.mdm_command_results pr ON pr.queue_id=pq.id AND pr.command_id=pc.id AND pr.enrolment_id=e.id
                      AND pr.status='Acknowledged' AND pr.received_at>=pq.sent_at AND pr.received_at<=OLD.stop_requested_at
                  JOIN public.mdm_profile_command_ownership po ON po.queue_id=pq.id AND po.command_uuid=pc.command_uuid
                      AND po.assignment_id=a.id AND po.generation<a.generation
                  JOIN public.mdm_profile_intent_receipts pi ON pi.assignment_id=a.id AND pi.generation=po.generation
                      AND pi.desired_profile_id=po.profile_id AND pi.desired_present
                      AND pi.authority='patcher_rollout' AND pi.patcher_publication=NEW.publication
                  JOIN public.mdm_profile_route_actions px ON px.id=po.action_id AND px.assignment_id=a.id AND px.generation=po.generation
                      AND px.profile_id=po.profile_id AND px.action='install' AND px.state='acknowledged' AND pq.sent_at>=px.created_at
                  JOIN public.mdm_profiles prefs ON prefs.id=po.profile_id AND prefs.source='patcher_publication'
                      AND prefs.profile_identifier=a.profile_identifier AND prefs.raw_profile=p.preferences_profile
                      AND prefs.raw_sha256=sha256(p.preferences_profile) AND prefs.raw_sha256=s.preferences_acked_sha256
                  JOIN public.mdm_activation_lock_authentications auth ON auth.device_channel_id=e.device_channel_id
                      AND auth.authentication_generation=s.authentication_generation
                  WHERE cmd.id=s.stop_profile_command_id AND cmd.request_type='InstallProfile'
                    AND pq.sent_at>=auth.authenticated_at AND pq.sent_at>=p.published_at AND pq.sent_at>=NEW.claimed_at
                    AND pr.received_at<=s.stop_requested_at AND q.sent_at>=x.created_at
                    AND a.effective_profile_id=profile.id AND a.effective_route='imperative' AND a.transition_state='effective'
                    AND intent.desired_present AND profile.raw_sha256<>prefs.raw_sha256
                    AND q.state='acknowledged' AND q.sent_at>=s.stop_requested_at AND q.sent_at>=OLD.stop_requested_at
                    AND result.status='Acknowledged' AND result.received_at>=q.sent_at AND result.received_at=s.stop_profile_acknowledged_at
                    AND a.owner='patcher' AND a.desired_present AND a.desired_profile_id=profile.id AND a.profile_identifier=profile.profile_identifier
                    AND intent.authority='patcher_rollout' AND intent.patcher_publication=NEW.publication
                    AND profile.raw_sha256=s.stop_profile_sha256 AND sha256(profile.raw_profile)=s.stop_profile_sha256
                  FOR SHARE OF a)
          ELSE false END) THEN
        RAISE EXCEPTION 'missing applied or drained patcher evidence' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_reviewed_claim() FROM PUBLIC;
CREATE TRIGGER reviewed_claim BEFORE INSERT OR UPDATE ON public.third_party_patcher_enrolment_title_claims
    FOR EACH ROW WHEN (NEW.installer_delivery_id IS NOT NULL) EXECUTE FUNCTION public.guard_reviewed_claim();

CREATE OR REPLACE FUNCTION public.guard_third_party_patcher_title_claim() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.installer_delivery_id IS NULL AND (NEW.state <> 'active' OR NEW.held_bundle IS NOT NULL
            OR EXISTS (SELECT 1 FROM public.third_party_patcher_profile_publications p
                WHERE p.publication=NEW.publication AND p.installer_revision_id IS NOT NULL)) THEN
            RAISE EXCEPTION 'patcher title claim starts active'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
        SELECT lower(item.target_bundle_identifier COLLATE "C") INTO NEW.held_bundle
            FROM public.mdm_package_catalogue_items item
            WHERE item.id = NEW.item_id
              AND item.delivery_route = 'patcher'
              AND item.retired_at IS NULL
              AND item.patcher_label = NEW.patcher_label
            FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'patcher title claim requires a live patcher-route catalogue item with matching label'
                USING ERRCODE = '23514', CONSTRAINT = 'mdm_package_catalogue_items_patcher_claims_active_check';
        END IF;
        -- Before 270 even two case aliases could already be held. Keep every
        -- such row unchanged and deny admission until the last one releases.
        -- Only historical claims can lack a key: the unique index serialises
        -- all new holds, including concurrent legacy and reviewed inserts.
        IF EXISTS (SELECT 1 FROM public.third_party_patcher_enrolment_title_claims old_claim
            JOIN public.mdm_package_catalogue_items old_item ON old_item.id=old_claim.item_id
            WHERE old_claim.enrolment_id=NEW.enrolment_id AND old_claim.held_bundle IS NULL
              AND old_claim.state IN ('active','stopping')
              AND lower(old_item.target_bundle_identifier COLLATE "C")=NEW.held_bundle) THEN
            RAISE EXCEPTION 'catalogue bundle still has a legacy patcher hold'
                USING ERRCODE='23505', CONSTRAINT='patcher_held_bundle';
        END IF;
    ELSE
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.enrolment_id IS DISTINCT FROM OLD.enrolment_id
           OR NEW.item_id IS DISTINCT FROM OLD.item_id
           OR NEW.authentication_generation IS DISTINCT FROM OLD.authentication_generation
           OR NEW.epoch IS DISTINCT FROM OLD.epoch
           OR NEW.publication IS DISTINCT FROM OLD.publication
           OR NEW.catalogue_release IS DISTINCT FROM OLD.catalogue_release
           OR NEW.patcher_label IS DISTINCT FROM OLD.patcher_label
           OR NEW.install_mode IS DISTINCT FROM OLD.install_mode
           OR NEW.expected_target_version IS DISTINCT FROM OLD.expected_target_version
           OR NEW.installer_delivery_id IS DISTINCT FROM OLD.installer_delivery_id
           OR NEW.held_bundle IS DISTINCT FROM OLD.held_bundle
           OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at THEN
            RAISE EXCEPTION 'patcher title claim provenance is immutable'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
        IF OLD.state = 'released' THEN
            RAISE EXCEPTION 'released patcher title claim is terminal'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
        IF OLD.state = 'active' AND NEW.state = 'released'
           AND NEW.release_reason = 'status-confirmed' THEN
            RAISE EXCEPTION 'status-confirmed release requires stopping state first'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
        IF OLD.state = 'stopping' AND (NEW.state <> 'released' OR NEW.stop_requested_at IS DISTINCT FROM OLD.stop_requested_at) THEN
            RAISE EXCEPTION 'stopping patcher title claim moves only to released'
                USING ERRCODE = '23514', CONSTRAINT = 'third_party_patcher_title_claims_state_check';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- Fixed consent can precede publication. Keep the legacy numeric publication
-- on old fixed events, but never accept a null, or one on follow-published.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_third_party_patcher_rollout_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_third_party_patcher_rollout_check CHECK (
    event_type NOT IN ('mdm.third-party-patcher.rollout-assignment-set', 'mdm.third-party-patcher.rollout-assignment-withdrawn') OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data->>'assignmentId' = subject_id::text
        AND data ?& ARRAY['schemaVersion','assignmentId','targetKind','targetId','effect']
        AND data - ARRAY['schemaVersion','assignmentId','targetKind','targetId','effect','publicationPolicy','publication','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
        AND data->>'targetKind' IN ('enrolment', 'group')
        AND (data->>'targetId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data->>'targetId' <> '00000000-0000-0000-0000-000000000000'
        AND data->>'effect' IN ('include', 'exclude')
        AND (
            (data->>'effect' = 'exclude' AND NOT (data ?| ARRAY['publicationPolicy','publication']))
            OR (data->>'effect' = 'include'
                AND data->>'publicationPolicy' IN ('fixed', 'follow-published')
                AND (NOT (data ? 'publication') OR data->>'publicationPolicy' = 'fixed')
                AND (NOT (data ? 'publication') OR (
                    jsonb_typeof(data->'publication') = 'number'
                    AND (data->>'publication') ~ '^[1-9][0-9]{0,18}$'
                )))
        )
        AND CASE WHEN data ? 'sessionId' THEN
                (data->>'sessionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'sessionId' <> '00000000-0000-0000-0000-000000000000'
                AND NOT (data ?| ARRAY['agentCredentialId','agentUseId'])
            ELSE
                (data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'agentCredentialId' <> '00000000-0000-0000-0000-000000000000'
                AND (data->>'agentUseId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'agentUseId' <> '00000000-0000-0000-0000-000000000000'
            END
    ) IS TRUE
) NOT VALID;

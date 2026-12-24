-- brewmdm-migration: 291
-- from-digest: 2d25608b2c263b2140b396ac38a275e725c38b93c6a41d0805d98dcebc95acc5
-- to-digest: eb3db195648148d47407bbe2f1bcf5deb28295a5a96352e6ae50e387cc981765
-- #1707: the patcher rollout may install the patcher once the Mac is ready for
-- it, and may take its preferences off again. One column is added, and no stored
-- data changes.

-- A rollout receipt may now ask for its profile to be absent. No person is named
-- for it, as for the install: the authority is the consent that ended.
ALTER TABLE public.mdm_profile_intent_receipts
    DROP CONSTRAINT mdm_profile_intent_receipts_layer_actor_check;
ALTER TABLE public.mdm_profile_intent_receipts
    ADD CONSTRAINT mdm_profile_intent_receipts_layer_actor_check CHECK (
        (authority = 'layer_composition' AND actor_user_id IS NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NOT NULL AND agent_use_id IS NULL)
        OR (authority IN ('operations.create', 'native_owner') AND actor_user_id IS NOT NULL AND actor_session_id IS NOT NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NULL)
        OR (authority = 'operations.create' AND actor_user_id IS NOT NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NOT NULL
            AND (desired_present OR desired_profile_id IS NULL))
        OR (authority = 'patcher_rollout' AND actor_user_id IS NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NULL AND presentation = 'automatic'
            AND desired_present = (desired_profile_id IS NOT NULL))
    );

-- Whether the Mac holds one publication's ignore-all preferences: this pairing's
-- own acknowledged install of exactly the reviewed bytes, seen in its profile
-- list and still wanted. The rule is the one fragment 1698 applied inline.
CREATE FUNCTION public.patcher_ignore_all_applied(mac uuid, generation uuid, issued bigint, at_time timestamptz) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.mdm_profile_assignments a
        JOIN public.mdm_enrolments e ON e.id=a.enrolment_id
        JOIN public.third_party_patcher_profile_publications p ON p.publication=issued
        JOIN public.mdm_profile_intent_receipts intent ON intent.id=a.authority_receipt_id AND intent.assignment_id=a.id
            AND intent.generation=a.generation AND intent.desired_profile_id=a.desired_profile_id
        JOIN public.mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation AND o.profile_id=a.desired_profile_id
        JOIN public.mdm_profile_route_actions x ON x.id=o.action_id AND x.assignment_id=a.id AND x.generation=a.generation
            AND x.profile_id=o.profile_id AND x.action='install' AND x.state='acknowledged'
        JOIN public.mdm_profiles profile ON profile.id=o.profile_id AND profile.source='patcher_publication'
        JOIN public.mdm_commands pc ON pc.command_uuid=o.command_uuid AND pc.request_type='InstallProfile'
        JOIN public.mdm_enrolment_queue pq ON pq.command_id=pc.id AND pq.id=o.queue_id AND pq.enrolment_id=e.id
        JOIN public.mdm_command_results pr ON pr.queue_id=pq.id AND pr.command_id=pc.id AND pr.enrolment_id=e.id
        JOIN public.mdm_activation_lock_authentications auth ON auth.device_channel_id=e.device_channel_id
            AND auth.authentication_generation=patcher_ignore_all_applied.generation
        WHERE a.enrolment_id=mac AND a.owner='patcher' AND a.desired_present AND a.effective_profile_id=profile.id
          AND a.transition_state='effective' AND a.effective_route='imperative' AND profile.profile_identifier=a.profile_identifier
          AND intent.authority='patcher_rollout' AND intent.patcher_publication=p.publication AND intent.desired_present
          AND pq.state='acknowledged' AND pq.sent_at>=auth.authenticated_at AND pq.sent_at>=p.published_at AND pq.sent_at>=x.created_at
          AND pr.status='Acknowledged' AND pr.received_at>=pq.sent_at AND pr.received_at<=at_time
          AND profile.raw_sha256=p.ignore_all_sha256 AND sha256(profile.raw_profile)=p.ignore_all_sha256);
$$;
REVOKE ALL ON FUNCTION public.patcher_ignore_all_applied(uuid,uuid,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.patcher_ignore_all_applied(uuid,uuid,bigint,timestamptz) TO brewmdm_app;

-- Whether the Mac's latest reading of the packaged definition files, under its
-- current pairing and for its latest sent package, matches the approved revision
-- and is at most one hour old. The hour is thirdpartypatcher.DefinitionEvidenceAge:
-- change both together.
CREATE FUNCTION public.definition_files_confirmed(mac uuid, generation uuid, assignment uuid, issued bigint, at_time timestamptz) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT coalesce((
        SELECT o.observed_at<=at_time AND o.observed_at>=at_time-interval '1 hour'
            AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(latest.definition_files) want
                WHERE NOT EXISTS (SELECT 1 FROM jsonb_array_elements(o.files) got
                    WHERE got->>'path'=want->>'path' AND got->'size'=want->'size' AND got->>'sha256'=want->>'sha256'
                      AND (o.evidence_kind='digest-size' OR (got->'uid'='0'::jsonb AND got->'gid'='0'::jsonb))))
        FROM (SELECT a.id,b.id AS binding,b.patcher_assignment_id,b.patcher_publication,r.definition_files,q.sent_at,q.state
            FROM public.mdm_enterprise_application_deliveries a
            JOIN public.third_party_patcher_definition_deliveries b ON b.id=a.definition_delivery_id
            JOIN public.mdm_package_catalogue_revisions r ON r.id=b.definition_revision_id
            JOIN public.mdm_commands c ON c.command_uuid=a.command_uuid
            JOIN public.mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=a.enrolment_id
            WHERE a.enrolment_id=mac AND b.patcher_generation=definition_files_confirmed.generation AND q.sent_at>=a.requested_at
            ORDER BY q.sent_at DESC,a.id DESC LIMIT 1) latest
        JOIN public.mdm_enrolments e ON e.id=mac
        JOIN public.mdm_agent_device_correlations link ON link.device_channel_id=e.device_channel_id AND link.status='verified'
        JOIN public.managed_endpoints ep ON ep.id=link.agent_device_id AND ep.status='active' AND ep.platform='macos'
        JOIN public.third_party_patcher_file_observations o ON o.attempt_id=latest.id AND o.definition_delivery_id=latest.binding
            AND o.authentication_generation=definition_files_confirmed.generation AND o.endpoint_id=ep.id AND o.correlation_id=link.id
            AND o.correlation_epoch=coalesce(link.authority_epoch,link.id) AND o.observed_at>=latest.sent_at
        WHERE latest.patcher_assignment_id=assignment AND latest.patcher_publication=issued AND latest.state='acknowledged'
            AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_device_correlations other
                WHERE other.agent_device_id=ep.id AND other.id<>link.id AND other.status IN ('verified','high'))
        ORDER BY o.observed_at DESC,o.received_at DESC,o.id DESC LIMIT 1),false);
$$;
REVOKE ALL ON FUNCTION public.definition_files_confirmed(uuid,uuid,uuid,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.definition_files_confirmed(uuid,uuid,uuid,bigint,timestamptz) TO brewmdm_app;

CREATE OR REPLACE FUNCTION public.guard_patcher_delivery() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.definition_delivery_id IS NOT NULL THEN
        IF NEW.verification_state<>'pending' OR NOT EXISTS (
            SELECT 1 FROM public.third_party_patcher_definition_deliveries b
            JOIN public.mdm_package_catalogue_revisions r ON r.id=b.definition_revision_id
            JOIN public.mdm_package_catalogue_items i ON i.id=r.item_id
            JOIN public.third_party_patcher_profile_publications p ON p.publication=b.patcher_publication
            JOIN public.mdm_enrolments e ON e.id=b.enrolment_id
            JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=b.patcher_generation
            JOIN public.third_party_patcher_enrolment_states s ON s.enrolment_id=e.id AND s.authentication_generation=b.patcher_generation
            JOIN public.mdm_commands cmd ON cmd.command_uuid=NEW.command_uuid AND cmd.request_type='InstallEnterpriseApplication'
            JOIN public.mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=e.id AND q.state='queued'
            WHERE b.id=NEW.definition_delivery_id AND b.created_at<=NEW.requested_at AND d.platform='macos'
              AND s.desired_publication=p.publication AND s.decision_state='eligible' AND s.custody='managed'
              AND s.observed_installation IN ('absent','managed')
              AND r.approved_at IS NOT NULL AND r.retired_at IS NULL AND i.retired_at IS NULL
              AND r.package_sha256=NEW.package_sha256 AND r.package_size=NEW.package_size
              AND public.patcher_ignore_all_applied(e.id,b.patcher_generation,p.publication,NEW.requested_at)) THEN
            RAISE EXCEPTION 'missing live definitions approval, ownership or applied ignore-all profile' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    -- A definition-bound publication admits the patcher only while the Mac holds
    -- the ignore-all preferences and its own recent reading shows every packaged
    -- file as reviewed. The helper is not required: the patcher installs it.
    IF NEW.requested_by_user_id IS NOT NULL OR NEW.verification_state<>'pending'
        OR NEW.patcher_generation='00000000-0000-0000-0000-000000000000'::uuid OR NOT EXISTS (
        SELECT 1 FROM public.third_party_patcher_profile_publications p
        JOIN public.mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id
        JOIN public.mdm_package_catalogue_items i ON i.id=r.item_id
        JOIN public.third_party_patcher_rollout_assignments a ON a.id=NEW.patcher_assignment_id
        JOIN public.mdm_enrolments e ON e.id=NEW.enrolment_id
        JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id
        WHERE p.publication=NEW.patcher_publication AND (p.definition_revision_id IS NULL OR (
              public.patcher_ignore_all_applied(NEW.enrolment_id,NEW.patcher_generation,NEW.patcher_publication,NEW.requested_at)
              AND public.definition_files_confirmed(NEW.enrolment_id,NEW.patcher_generation,NEW.patcher_assignment_id,NEW.patcher_publication,NEW.requested_at)
              AND EXISTS (SELECT 1 FROM public.third_party_patcher_enrolment_states s WHERE s.enrolment_id=e.id
                  AND s.authentication_generation=NEW.patcher_generation AND s.desired_publication=p.publication
                  AND s.decision_state='eligible' AND s.custody='managed' AND s.observed_installation IN ('absent','managed'))))
          AND r.approved_at IS NOT NULL AND r.retired_at IS NULL AND i.retired_at IS NULL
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

-- Whose patcher is on the Mac: nobody's or the user's (none), this server's
-- installer has left and the app has not been seen (awaiting), or this server's
-- (ours). It counts only for the row's authentication generation.
ALTER TABLE public.third_party_patcher_enrolment_states
    ADD COLUMN patcher_claim text NOT NULL DEFAULT 'none' CHECK (patcher_claim IN ('none', 'awaiting', 'ours'));
GRANT UPDATE (patcher_claim) ON public.third_party_patcher_enrolment_states TO brewmdm_app;

-- An administrator admits a definitions package, which installs files and no
-- app, so its creation is audited by delivery route instead of by target. The
-- catalogue fact check is restated with that one case added.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_package_catalogue_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_package_catalogue_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true
        WHEN jsonb_typeof(data) = 'object' THEN (
            actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND actor_device_id IS NULL
            AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'itemId') = 'string'
                AND (data->>'itemId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'itemId' <> '00000000-0000-0000-0000-000000000000'
            AND data->>'itemId' = subject_id::text
            AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
            AND jsonb_typeof(COALESCE(data->'sessionId', data->'agentCredentialId')) = 'string'
                AND (COALESCE(data->>'sessionId', data->>'agentCredentialId')) COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND COALESCE(data->>'sessionId', data->>'agentCredentialId') <> '00000000-0000-0000-0000-000000000000'
            AND CASE event_type
                WHEN 'mdm.package-catalogue.item-renamed' THEN
                    data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId'] = '{}'::jsonb
                WHEN 'mdm.package-catalogue.item-created' THEN
                    data ?& ARRAY['schemaVersion','itemId','installerIdentifier','publisherTeamId']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','installerIdentifier','publisherTeamId','targetBundleIdentifier','deliveryRoute'] = '{}'::jsonb
                    AND jsonb_typeof(data->'installerIdentifier') = 'string'
                AND octet_length(data->>'installerIdentifier') BETWEEN 1 AND 255
                    AND jsonb_typeof(data->'publisherTeamId') = 'string'
                    AND (data->>'publisherTeamId') COLLATE "C" ~ '^[A-Z0-9]{10}$'
                    AND CASE WHEN data ? 'deliveryRoute'
                        THEN data->'deliveryRoute' = '"definitions"'::jsonb AND NOT (data ? 'targetBundleIdentifier')
                        ELSE jsonb_typeof(data->'targetBundleIdentifier') = 'string'
                            AND octet_length(data->>'targetBundleIdentifier') BETWEEN 1 AND 255 END
                WHEN 'mdm.package-catalogue.revision-admitted' THEN
                    data ?& ARRAY['schemaVersion','itemId','revisionId','revisionNumber','packageSha256','packageSize']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','revisionId','revisionNumber','packageSha256','packageSize'] = '{}'::jsonb
                    AND jsonb_typeof(data->'revisionId') = 'string'
                AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000'
                    AND jsonb_typeof(data->'packageSha256') = 'string'
                AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
                    AND jsonb_typeof(data->'revisionNumber') = 'number'
                    AND (data->>'revisionNumber') ~ '^[1-9][0-9]{0,8}$'
                    AND jsonb_typeof(data->'packageSize') = 'number'
                    AND (data->>'packageSize') ~ '^[1-9][0-9]{0,18}$'
                WHEN 'mdm.package-catalogue.revision-refused' THEN
                    data ?& ARRAY['schemaVersion','itemId','reason']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','reason','packageSha256'] = '{}'::jsonb
                    AND data->'reason' IN ('"format"'::jsonb, '"integrity"'::jsonb, '"signature"'::jsonb, '"trust"'::jsonb, '"publisher"'::jsonb, '"identity"'::jsonb, '"target"'::jsonb, '"size"'::jsonb, '"declared-digest"'::jsonb, '"source-unavailable"'::jsonb, '"source-address"'::jsonb)
                    AND (NOT (data ? 'packageSha256') OR (jsonb_typeof(data->'packageSha256') = 'string'
                AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'))
                WHEN 'mdm.package-catalogue.revision-approved' THEN
                    data ?& ARRAY['schemaVersion','itemId','revisionId','packageSha256']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','revisionId','packageSha256'] = '{}'::jsonb
                    AND jsonb_typeof(data->'revisionId') = 'string'
                AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000'
                    AND jsonb_typeof(data->'packageSha256') = 'string'
                AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
                WHEN 'mdm.package-catalogue.revision-promoted' THEN
                    data ?& ARRAY['schemaVersion','itemId','revisionId','packageSha256']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','revisionId','packageSha256','previousRevisionId'] = '{}'::jsonb
                    AND jsonb_typeof(data->'revisionId') = 'string'
                AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000'
                    AND jsonb_typeof(data->'packageSha256') = 'string'
                AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
                    AND (NOT (data ? 'previousRevisionId') OR (jsonb_typeof(data->'previousRevisionId') = 'string'
                AND (data->>'previousRevisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'previousRevisionId' <> '00000000-0000-0000-0000-000000000000'))
                ELSE false
            END
        ) IS TRUE
        ELSE false
    END
) NOT VALID;

-- The server ends an app session whose answer the app never received. The fact
-- names the session and that one reason, as the created fact names its session.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_app_session_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_app_session_check CHECK (
    CASE WHEN event_type NOT IN ('mdm.app-session.created', 'mdm.app-session.refused', 'mdm.app-session.ended') THEN true ELSE (
        actor_user_id IS NULL AND actor_device_id IS NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND CASE event_type
            WHEN 'mdm.app-session.created' THEN
                subject_id IS NOT NULL
                AND data->>'sessionId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data - ARRAY['schemaVersion','sessionId'] = '{}'::jsonb
            WHEN 'mdm.app-session.ended' THEN
                subject_id IS NOT NULL
                AND data->>'sessionId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'reason' = 'unreceived'
                AND data - ARRAY['schemaVersion','sessionId','reason'] = '{}'::jsonb
            ELSE
                data->>'reason' IN ('refused', 'rate-limited')
                AND (data->>'reason' = 'rate-limited') = (subject_id IS NOT NULL)
                AND data - ARRAY['schemaVersion','reason'] = '{}'::jsonb
        END
    ) IS TRUE END
) NOT VALID;

-- The three shared audit predicates of fragment 1710, admitting that name too.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_event_type_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_event_type_check CHECK (
CASE
    WHEN event_type IN ('mdm.app-session.created', 'mdm.app-session.refused', 'mdm.app-session.ended', 'mdm.migration-wave.created', 'mdm.migration-wave.updated', 'mdm.migration-wave.closed', 'mdm.migration-wave.devices-added', 'mdm.migration-wave.devices-removed', 'mdm.agent-rollout.retry-requested', 'mdm.agent-rollout.token-delivered', 'mdm.agent-rollout.delivery-settled') THEN true
    WHEN event_type IN ('mdm.enrolment-issuer.saved', 'mdm.enrolment-issuer.activated', 'mdm.enrolment-issuer.retired', 'mdm.enrolment.external-identity-issued') THEN true
    WHEN event_type IN ('mdm.package-catalogue.curated-policy-changed', 'mdm.package-catalogue.curated-policy-applied') THEN true
    WHEN event_type IN (
    'user.role-assigned',
    'oidc.role-first-used',
    'package.local-command.outcome',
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
CASE
    WHEN event_type IN ('mdm.app-session.created', 'mdm.app-session.refused', 'mdm.app-session.ended', 'mdm.migration-wave.created', 'mdm.migration-wave.updated', 'mdm.migration-wave.closed', 'mdm.migration-wave.devices-added', 'mdm.migration-wave.devices-removed', 'mdm.agent-rollout.retry-requested', 'mdm.agent-rollout.token-delivered', 'mdm.agent-rollout.delivery-settled') THEN true
    WHEN event_type IN ('mdm.enrolment-issuer.saved', 'mdm.enrolment-issuer.activated', 'mdm.enrolment-issuer.retired', 'mdm.enrolment.external-identity-issued') THEN true
    WHEN event_type IN ('mdm.package-catalogue.curated-policy-changed', 'mdm.package-catalogue.curated-policy-applied') THEN true
    WHEN event_type IN (
    'user.role-assigned',
    'oidc.role-first-used',
    'package.local-command.outcome',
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
CASE
    WHEN event_type IN ('mdm.app-session.created', 'mdm.app-session.refused', 'mdm.app-session.ended', 'mdm.migration-wave.created', 'mdm.migration-wave.updated', 'mdm.migration-wave.closed', 'mdm.migration-wave.devices-added', 'mdm.migration-wave.devices-removed', 'mdm.agent-rollout.retry-requested', 'mdm.agent-rollout.token-delivered', 'mdm.agent-rollout.delivery-settled') THEN true
    WHEN event_type IN ('mdm.enrolment-issuer.saved', 'mdm.enrolment-issuer.activated', 'mdm.enrolment-issuer.retired', 'mdm.enrolment.external-identity-issued') THEN true
    WHEN event_type IN ('mdm.package-catalogue.curated-policy-changed', 'mdm.package-catalogue.curated-policy-applied') THEN true
    WHEN event_type IN (
    'user.role-assigned',
    'oidc.role-first-used',
    'package.local-command.outcome',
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

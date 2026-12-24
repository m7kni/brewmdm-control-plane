-- brewmdm-migration: 295
-- from-digest: a2c18564088dfe23c797c449504f6aed0493b68a8eb50155cd493b01eb4900bc
-- to-digest: 7164fd620500a5416a97eab43bc50d268f17b8bf06d9e5222572101ff0cd03a2
-- #1707 and #4105: App Auto-Patch may update a reviewed title on a Mac. Two
-- columns are added and the claim guards are restated. No stored data changes.

-- The preferences that let the reviewed title be updated, beside the ignore-all
-- ones that a Mac gets first. Consent names their exact bytes. A review from
-- before this has none, so it installs the patcher but never starts a title.
ALTER TABLE public.third_party_patcher_profile_publications
    ADD COLUMN title_preferences_profile bytea,
    ADD CONSTRAINT patcher_publication_titles CHECK (title_preferences_profile IS NULL
        OR (definition_revision_id IS NOT NULL AND octet_length(title_preferences_profile) BETWEEN 1 AND 131072));
ALTER TABLE public.third_party_patcher_rollout_assignments
    ADD COLUMN reviewed_title_preferences_sha256 bytea,
    ADD CONSTRAINT patcher_reviewed_titles_profile CHECK (reviewed_title_preferences_sha256 IS NULL
        OR (definition_revision_id IS NOT NULL AND octet_length(reviewed_title_preferences_sha256)=32));

CREATE OR REPLACE FUNCTION public.guard_reviewed_publication() RETURNS trigger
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
          AND a.definition_revision_id IS NOT DISTINCT FROM NEW.definition_revision_id
          AND a.ignore_all_sha256 IS NOT DISTINCT FROM NEW.ignore_all_sha256
          AND a.reviewed_title_preferences_sha256 IS NOT DISTINCT FROM sha256(NEW.title_preferences_profile)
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

CREATE OR REPLACE FUNCTION public.guard_effective_patcher_consent() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    selected uuid;
    issued bigint;
BEGIN
    IF TG_TABLE_NAME IN ('mdm_enterprise_application_deliveries','third_party_patcher_definition_deliveries') THEN
        selected := NEW.patcher_assignment_id;
        issued := NEW.patcher_publication;
    ELSE
        -- A claim outlives the assignment its installer was sent under, so any
        -- uncontested assignment for the same publication will do.
        issued := NEW.publication;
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
        WHERE (selected IS NULL OR a.id=selected) AND a.effect='include' AND a.reviewed_content_sha256=p.reviewed_content_sha256
          AND a.definition_revision_id IS NOT DISTINCT FROM p.definition_revision_id
          AND a.ignore_all_sha256 IS NOT DISTINCT FROM p.ignore_all_sha256
          AND a.reviewed_title_preferences_sha256 IS NOT DISTINCT FROM sha256(p.title_preferences_profile)
          AND a.reviewed_release=p.catalogue_release AND a.reviewed_installer_sha256=r.package_sha256
          AND a.reviewed_preferences_sha256=sha256(p.preferences_profile) AND a.reviewed_labels_sha256=p.labels_sha256
          AND a.reviewed_service_management_sha256 IS NOT DISTINCT FROM sha256(p.service_management_profile)
          AND a.reviewed_notifications_sha256 IS NOT DISTINCT FROM sha256(p.notifications_profile)
          AND a.reviewed_access_sha256 IS NOT DISTINCT FROM sha256(p.access_profile)
          AND NOT EXISTS (SELECT 1 FROM covered b WHERE b.effect='exclude' OR
              (b.definition_revision_id,b.ignore_all_sha256,b.reviewed_title_preferences_sha256,b.reviewed_content_sha256,b.reviewed_release,b.reviewed_installer_sha256,b.reviewed_preferences_sha256,
               b.reviewed_labels_sha256,b.reviewed_service_management_sha256,b.reviewed_notifications_sha256,b.reviewed_access_sha256,
               b.reviewed_titles,b.ignore_external_drives) IS DISTINCT FROM
              (a.definition_revision_id,a.ignore_all_sha256,a.reviewed_title_preferences_sha256,a.reviewed_content_sha256,a.reviewed_release,a.reviewed_installer_sha256,a.reviewed_preferences_sha256,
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

-- A renewed review publishes again while the patcher already on the Mac keeps
-- the delivery that installed it. The guard below matches the two by package.
ALTER TABLE public.third_party_patcher_enrolment_title_claims
    DROP CONSTRAINT patcher_claim_delivery,
    DROP CONSTRAINT third_party_patcher_enrolment_title_claims_release_reason_check,
    ADD CONSTRAINT patcher_claim_delivery FOREIGN KEY (installer_delivery_id)
        REFERENCES public.mdm_enterprise_application_deliveries(id),
    ADD CONSTRAINT patcher_claim_release_reason CHECK (release_reason IS NULL
        OR release_reason IN ('status-confirmed', 'profile-superseded', 'enrolment-reset', 'restrictions-restored'));

-- Whether the Mac holds one publication's title preferences (titles) or its
-- ignore-all ones, from an install queued at or after since: this pairing's own
-- acknowledged install of exactly those bytes, seen in its profile list and
-- still wanted.
CREATE FUNCTION public.patcher_preferences_applied(mac uuid, generation uuid, issued bigint, titles boolean, since timestamptz) RETURNS boolean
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
            AND auth.authentication_generation=patcher_preferences_applied.generation
        WHERE a.enrolment_id=mac AND a.owner='patcher' AND a.desired_present AND a.effective_profile_id=profile.id
          AND a.transition_state='effective' AND a.effective_route='imperative' AND profile.profile_identifier=a.profile_identifier
          AND intent.authority='patcher_rollout' AND intent.patcher_publication=p.publication AND intent.desired_present
          AND pq.state='acknowledged' AND pq.sent_at>=auth.authenticated_at AND pq.sent_at>=p.published_at AND pq.sent_at>=x.created_at
          AND x.created_at>=since AND pr.status='Acknowledged' AND pr.received_at>=pq.sent_at
          AND profile.raw_sha256=CASE WHEN titles THEN sha256(p.title_preferences_profile) ELSE p.ignore_all_sha256 END
          AND sha256(profile.raw_profile)=profile.raw_sha256);
$$;
REVOKE ALL ON FUNCTION public.patcher_preferences_applied(uuid,uuid,bigint,boolean,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.patcher_preferences_applied(uuid,uuid,bigint,boolean,timestamptz) TO brewmdm_app;

-- Whether title preferences queued at or after since have left for the Mac. No
-- answer is needed: a Mac can act on a command it never answered. Only database
-- times are compared, so a slow server clock cannot hide a send.
CREATE FUNCTION public.patcher_titles_sent(mac uuid, issued bigint, since timestamptz) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.mdm_profile_assignments a
        JOIN public.mdm_profile_command_ownership o ON o.assignment_id=a.id
        JOIN public.mdm_profile_route_actions x ON x.id=o.action_id AND x.action='install'
        JOIN public.mdm_profiles profile ON profile.id=o.profile_id
        JOIN public.mdm_commands c ON c.command_uuid=o.command_uuid AND c.request_type='InstallProfile'
        JOIN public.mdm_enrolment_queue q ON q.id=o.queue_id AND q.command_id=c.id
        JOIN public.third_party_patcher_profile_publications p ON p.publication=issued
        WHERE a.enrolment_id=mac AND a.owner='patcher' AND q.sent_at IS NOT NULL AND x.created_at>=since
          AND profile.raw_sha256=sha256(p.title_preferences_profile));
$$;
REVOKE ALL ON FUNCTION public.patcher_titles_sent(uuid,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.patcher_titles_sent(uuid,bigint,timestamptz) TO brewmdm_app;

-- A claim gives one app on one Mac to the patcher. It is reserved before the
-- title preferences can be sent, because the patcher may act as soon as they
-- arrive, so the installer and the definition files must be proven by then. It
-- is active only while the Mac holds those preferences. Once they may have
-- reached the Mac, it ends only when the ignore-all ones are back.
CREATE OR REPLACE FUNCTION public.guard_reviewed_claim() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    ready boolean;
BEGIN
    IF TG_OP='INSERT' THEN
        SELECT lower(i.target_bundle_identifier COLLATE "C") INTO NEW.held_bundle
        FROM public.mdm_package_catalogue_items i
        JOIN public.third_party_patcher_profile_publications p ON p.publication=NEW.publication
        JOIN public.mdm_enterprise_application_deliveries d ON d.id=NEW.installer_delivery_id AND d.enrolment_id=NEW.enrolment_id
            AND d.patcher_generation=NEW.authentication_generation AND d.definition_delivery_id IS NULL
        JOIN public.mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id AND r.package_sha256=d.package_sha256
        JOIN public.mdm_enrolments e ON e.id=NEW.enrolment_id
        JOIN public.mdm_devices m ON m.device_channel_id=e.device_channel_id
        WHERE i.id=NEW.item_id AND p.catalogue_release=NEW.catalogue_release
          AND e.enabled AND NOT e.checked_out AND m.authentication_generation=NEW.authentication_generation
          AND EXISTS (SELECT 1 FROM public.third_party_patcher_rollout_assignments a
              WHERE a.withdrawn_at IS NULL AND a.reviewed_content_sha256=p.reviewed_content_sha256
                AND a.reviewed_titles @> jsonb_build_array(jsonb_build_object('itemId',i.id,'patcherLabel',NEW.patcher_label,
                  'targetBundleIdentifier',i.target_bundle_identifier,'publisherTeamId',i.publisher_team_id,'install','update')));
        IF NEW.held_bundle IS NULL OR NEW.state<>'reserved' THEN
            RAISE EXCEPTION 'reviewed title must start with a matching reservation' USING ERRCODE='23514';
        END IF;
    ELSIF OLD.state IN ('reserved','active') AND NEW.state='stopping' THEN
        RETURN NEW;
    ELSIF NEW.state='released' AND NEW.release_reason='enrolment-reset' AND EXISTS (
        SELECT 1 FROM public.mdm_enrolments e JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id
        WHERE e.id=NEW.enrolment_id AND (e.checked_out OR d.authentication_generation<>NEW.authentication_generation)) THEN
        RETURN NEW;
    ELSIF OLD.state='stopping' AND NEW.state='released' THEN
        IF NEW.release_reason='profile-superseded'
              AND NOT public.patcher_titles_sent(NEW.enrolment_id,NEW.publication,NEW.claimed_at)
           OR NEW.release_reason='restrictions-restored'
              AND public.patcher_preferences_applied(NEW.enrolment_id,NEW.authentication_generation,NEW.publication,false,OLD.stop_requested_at) THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'the Mac may still update the title' USING ERRCODE='23514';
    ELSIF NOT (OLD.state='reserved' AND NEW.state='active') THEN
        RAISE EXCEPTION 'patcher title claim cannot take that step' USING ERRCODE='23514';
    END IF;
    -- A publication from before definitions were bound may hold an app, but can
    -- never start it.
    IF TG_OP='INSERT' AND EXISTS (SELECT 1 FROM public.third_party_patcher_profile_publications p
        WHERE p.publication=NEW.publication AND p.definition_revision_id IS NULL) THEN
        RETURN NEW;
    END IF;
    SELECT EXISTS (SELECT 1 FROM public.third_party_patcher_enrolment_states s
        JOIN public.mdm_enrolments e ON e.id=s.enrolment_id AND e.enabled AND NOT e.checked_out
        JOIN public.mdm_devices m ON m.device_channel_id=e.device_channel_id AND m.authentication_generation=s.authentication_generation
        JOIN public.third_party_patcher_profile_publications p ON p.publication=NEW.publication AND p.title_preferences_profile IS NOT NULL
        JOIN public.mdm_enterprise_application_deliveries d ON d.id=NEW.installer_delivery_id
        JOIN public.mdm_commands c ON c.command_uuid=d.command_uuid
        JOIN public.mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=e.id AND q.sent_at IS NOT NULL
        WHERE s.enrolment_id=NEW.enrolment_id AND s.authentication_generation=NEW.authentication_generation
          AND s.custody='managed' AND s.decision_state='eligible' AND s.desired_publication=NEW.publication
          AND s.patcher_claim='ours' AND s.observed_installation='managed'
          AND CASE WHEN TG_OP='UPDATE' THEN
              public.patcher_preferences_applied(NEW.enrolment_id,NEW.authentication_generation,NEW.publication,true,NEW.claimed_at)
          ELSE EXISTS (SELECT 1 FROM public.third_party_patcher_definition_deliveries b
              WHERE b.enrolment_id=NEW.enrolment_id AND b.patcher_generation=NEW.authentication_generation AND b.patcher_publication=NEW.publication
                AND public.definition_files_confirmed(NEW.enrolment_id,NEW.authentication_generation,b.patcher_assignment_id,NEW.publication,clock_timestamp()))
          END) INTO ready;
    IF NOT ready THEN
        RAISE EXCEPTION 'missing installed patcher, confirmed definitions or applied title preferences' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;

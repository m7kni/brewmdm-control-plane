package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeliveryAuthorityMigration270(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "270" })
	if index < 1 || current.Steps[index-1].ID != "269" {
		t.Fatal("missing transition from 269")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != "4c0e9e2abd11eb8cb14839b758f3bbbd6a2762535c485d6e99814981b45b3100" ||
		target.HexDigest() != "12e6a1d8a0b552e315d311ca4cb43207c0a1a85cfd32d794f991ac895ea3b15f" || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("wrong delivery authority transition")
	}
	h := startEmptyParallel(t)
	var catalog []byte
	for _, name := range []string{"fresh", "upgrade269"} {
		if !t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			if name == "fresh" {
				fingerprinttest.Apply(ctx, t, h, target)
			} else {
				if catalog == nil {
					// A focused upgrade run still compares against a fresh catalogue.
					fingerprinttest.Apply(ctx, t, h, target)
					catalog = fingerprinttest.CatalogFingerprint(ctx, t, h)
				}
				h.Reset(t)
				fingerprinttest.Apply(ctx, t, h, prior)
			}
			f := newPersistedReaderSetFixture(t, h)
			app := h.ApplicationPool()
			exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
			var actor uuid.UUID
			if err := app.QueryRow(ctx, `SELECT enrollment_approving_owner_user_id FROM managed_endpoints WHERE id=$1`, f.deviceID).Scan(&actor); err != nil {
				t.Fatal(err)
			}
			enrol, generation, ordinary := uuid.New(), uuid.New(), uuid.New()
			exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation,platform,model_family,operating_system,os_version) VALUES('authority-test',$1,'macos','Mac','macOS','15.6')`, generation)
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'authority-test','authority-test','device','topic','fixture','00',true,1)`, enrol)
			exec(`INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,
 proposed_name,endpoint_update_variant,device_identity_custody,status,key_possession_verified_at,created_at,expires_at)
 SELECT $1,gen_random_uuid(),gen_random_uuid(),sha256(uuid_send($1)),sha256('ordinary'::bytea),material,sha256(material),'Ordinary','test',
 'system-keychain-root-helper/v1','approved',now(),now()-interval '1 minute',now()+interval '1 hour'
 FROM (SELECT decode('04','hex')||sha256(uuid_send($1))||sha256(uuid_send($1)) AS material) f`, ordinary)
			exec(`INSERT INTO device_enrollment_approvals(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint)
 VALUES(gen_random_uuid(),$1,$2,'approved',now(),sha256(uuid_send($1)),sha256('ordinary'::bytea))`, ordinary, actor)
			exec(`INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at) VALUES(1,'1.5.5','{}',$1,gen_random_uuid(),now())`, actor)
			exec(`INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at) VALUES(1,1,'1.5.5','editor',$1,gen_random_uuid(),now())`, actor)
			exec(`INSERT INTO audit_events(event_type,occurred_at) VALUES('foundation.started',clock_timestamp())`)
			legacy, oldGeneration := uuid.New(), uuid.New()
			exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation,platform,model_family,operating_system,os_version) VALUES('earlier-test',$1,'macos','Mac','macOS','15.6')`, oldGeneration)
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'earlier-test','earlier-test','device','topic','fixture','00',true,1)`, legacy)
			exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES(gen_random_uuid(),'earlier-test',$1,'verified','verified','{}',sha256('{}'::bytea),now())`, f.deviceID)
			exec(`INSERT INTO third_party_patcher_status_receipts(id,enrolment_id,authentication_generation,endpoint_id,correlation_id,correlation_epoch,observed_at,received_at,reported_state,helper_running,compliance_status,receipt_digest)
 SELECT gen_random_uuid(),$1,$2,agent_device_id,id,id,now(),now(),'disabled',false,'not-checked',sha256('earlier'::bytea) FROM mdm_agent_device_correlations WHERE device_channel_id='earlier-test'`, legacy, oldGeneration)
			exec(`INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,created_by_user_id,created_by_session_id,created_at,reviewed_release,reviewed_installer_sha256,reviewed_content_sha256,reviewed_preferences_sha256,ignore_external_drives,reviewed_titles)
 VALUES(gen_random_uuid(),'enrolment',$1,'include',$2,gen_random_uuid(),now(),'4.1.0-160',sha256('old'::bytea),sha256('old'::bytea),sha256('old'::bytea),true,'[]')`, legacy, actor)
			exec(`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES(gen_random_uuid(),'Earlier','test.example.earlier.pkg','ABCDE12345','test.example.Tool','CFBundleVersion',$1,now(),'patcher','earlier')`, actor)
			exec(legacyTitleHold, enrol, generation)
			if name == "upgrade269" {
				fingerprinttest.Apply(ctx, t, h, target)
				if !bytes.Equal(catalog, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
					t.Fatal("fresh and upgraded catalogues differ")
				}
			} else {
				catalog = fingerprinttest.CatalogFingerprint(ctx, t, h)
			}
			assertMigrationState(ctx, t, h, target, index+1)
			var ok bool
			if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_enrollment_approvals WHERE claim_id=$1 AND owner_user_id=$2 AND decision='approved'
 AND num_nonnulls(reader_occurrence_id,reader_actor_session_id,reader_agent_use_id,reader_withdrawn_at)=0)
 AND EXISTS(SELECT 1 FROM third_party_patcher_profile_publications WHERE publication=1 AND preferences_profile='editor' AND installer_revision_id IS NULL)
 AND EXISTS(SELECT 1 FROM third_party_patcher_status_receipts WHERE enrolment_id=$3 AND work_drained IS NULL AND installer_delivery_id IS NULL AND publication IS NULL)
 AND EXISTS(SELECT 1 FROM third_party_patcher_rollout_assignments WHERE enrolment_id=$3 AND publication IS NULL AND publication_policy='fixed' AND reviewed_content_sha256=sha256('old'::bytea))
 AND EXISTS(SELECT 1 FROM audit_events WHERE event_type='foundation.started')`, ordinary, actor, legacy).Scan(&ok); err != nil || !ok {
				t.Fatalf("legacy evidence changed: %v", err)
			}
			for _, sql := range []string{`SELECT reader_stage FROM device_enrollment_claims`, `SELECT id FROM device_reader_occurrences`, `SELECT ciphertext FROM mdm_app_config_revisions`, `UPDATE third_party_patcher_profile_publications SET installer_revision_id=gen_random_uuid()`} {
				_, err := app.Exec(ctx, sql)
				requireReaderSetError(t, sql, err, "42501", "", "")
			}
			_, err := app.Exec(ctx, `UPDATE device_enrollment_approvals SET reader_occurrence_id=gen_random_uuid(),reader_actor_session_id=gen_random_uuid() WHERE claim_id=$1`, ordinary)
			requireReaderSetError(t, "retrofitted confirmation", err, "23514", "", "")
			// The 269 pairing fixture shares its caller's immutable signing root and baseline.
			exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) SELECT 1,instance_id,decode(repeat('01',65),'hex'),sha256('fixture'::bytea),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',now() FROM brewmdm_instance_identity`)
			exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES(gen_random_uuid(),1,$1,now(),1,'{}',sha256('{}'::bytea))`, actor)
			verifyPairedProjection(t, app, actor, enrol, generation, true)
			verifyDeliveryAudit(t, h, f)
			verifyReviewedPatcher(t, h, actor, enrol, generation)
		}) {
			return
		}
	}
}

const legacyTitleHold = `INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,state,claimed_at)
 SELECT gen_random_uuid(),$1,id,$2,gen_random_uuid(),1,'1.5.5',patcher_label,'update','active',clock_timestamp() FROM mdm_package_catalogue_items WHERE patcher_label='earlier'`

func acknowledgePatcherProfile(t *testing.T, h *testdb.Harness, enrol uuid.UUID, identifier, payload string, position int) uuid.UUID {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
	profile, assignment, receipt, action, cmd, queue := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,'com.brewmdm.third-party-patcher.'||$2::text,gen_random_uuid(),$3,sha256($3::bytea),ARRAY['com.example.payload'],'patcher_publication')`, profile, identifier, []byte(payload))
	var generation int64
	if err := app.QueryRow(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner)
 VALUES($1,$2,'com.brewmdm.third-party-patcher.'||$4::text,$3,$3,true,'imperative','imperative','imperative_below_product_floor',sha256($5::bytea),1,'effective','patcher')
 ON CONFLICT (enrolment_id,profile_identifier) DO UPDATE SET generation=mdm_profile_assignments.generation+1,
 desired_profile_id=excluded.desired_profile_id,effective_profile_id=excluded.effective_profile_id,route_input_digest=excluded.route_input_digest
 RETURNING id,generation`, assignment, enrol, profile, identifier, []byte(payload)).Scan(&assignment, &generation); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,authority,desired_profile_id,desired_present,authorised_profile_set_digest,patcher_publication)
 VALUES($1,sha256(uuid_send($1)),sha256($4::bytea),$2,$5,'patcher_rollout',$3,true,sha256($4::bytea),2)`, receipt, assignment, profile, []byte(payload), generation)
	exec(`UPDATE mdm_profile_assignments SET authority_receipt_id=$2 WHERE id=$1`, assignment, receipt)
	exec(`INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,state) VALUES($1,$2,$4,'install',$3,'acknowledged')`, action, assignment, profile, generation)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,gen_random_uuid()::text,'InstallProfile','fixture',now()+interval '1 hour')`, cmd)
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) VALUES($1,$2,$3,$4,'acknowledged',clock_timestamp(),1)`, queue, enrol, cmd, position)
	exec(`INSERT INTO mdm_profile_command_ownership(queue_id,assignment_id,generation,action_id,profile_id,command_uuid) SELECT $1,$2,$6,$3,$4,command_uuid FROM mdm_commands WHERE id=$5`, queue, assignment, action, profile, cmd, generation)
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, queue, enrol, cmd)
	return cmd
}

func verifyReviewedPatcher(t *testing.T, h *testdb.Harness, actor, enrol, generation uuid.UUID) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
	refuse := func(sql string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, sql, args...)
		requireReaderSetError(t, sql, err, "23514", "", "")
	}
	item, installer, rev, assignment, delivery := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'Tool','test.example.tool.pkg','ABCDE12345','test.example.tool','CFBundleVersion',$3,now(),'patcher','tool'),
 ($2,'Installer','test.example.installer.pkg','ABCDE12345','test.example.installer','CFBundleVersion',$3,now(),'command',NULL)`, item, installer, actor)
	exec(`INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at)
 VALUES($1,$2,1,sha256('installer'::bytea),10,concat_ws('.', '4.1.0', '160'),'160','ABCDE12345','Example',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$3,now(),$3,now())`, rev, installer, actor)
	exec(`INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,created_by_user_id,created_by_session_id,created_at,
 reviewed_release,reviewed_installer_sha256,reviewed_content_sha256,reviewed_preferences_sha256,ignore_external_drives,reviewed_labels_sha256,reviewed_service_management_sha256,reviewed_titles)
 VALUES($1,'enrolment',$2,'include',$3,gen_random_uuid(),now(),'4.1.0-160',sha256('installer'::bytea),sha256('review'::bytea),sha256('prefs'::bytea),true,sha256('labels'::bytea),sha256('service'::bytea),
 jsonb_build_array(jsonb_build_object('itemId',$4::uuid,'patcherLabel','tool','targetBundleIdentifier','test.example.tool','publisherTeamId','ABCDE12345','install','update')))`, assignment, enrol, actor, item)
	exec(`INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at) VALUES(2,'4.1.0-160','{}',$1,gen_random_uuid(),now())`, actor)
	const publish = `INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at,reviewed_content_sha256,installer_revision_id,labels_sha256,notifications_profile,service_management_profile)
 VALUES(2,2,$3,'prefs',$1,gen_random_uuid(),now(),sha256('review'::bytea),$2,sha256($4::bytea),$5,'service')`
	refuse(publish, actor, rev, "4.1.0-161", []byte("labels"), nil)
	refuse(publish, actor, rev, "4.1.0-160", []byte("unreviewed"), nil)
	refuse(publish, actor, rev, "4.1.0-160", []byte("labels"), []byte("unreviewed"))
	exec(publish, actor, rev, "4.1.0-160", []byte("labels"), nil)
	group := uuid.New()
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Overlap',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,'Overlap',sha256('members'::bytea),$2,now() FROM g`, group, actor)
	exec(`INSERT INTO device_group_memberships(group_id,revision,endpoint_id) SELECT $1,1,agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id='authority-test'`, group)
	const exclude = `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,group_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at) VALUES(gen_random_uuid(),'group',$1,'exclude',NULL,$2,gen_random_uuid(),now())`
	const withdraw = `UPDATE third_party_patcher_rollout_assignments SET withdrawn_at=clock_timestamp(),withdrawn_by_user_id=$2,withdrawn_by_session_id=gen_random_uuid() WHERE group_id=$1 AND withdrawn_at IS NULL`
	const conflict = `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,group_id,effect,created_by_user_id,created_by_session_id,created_at,reviewed_release,reviewed_installer_sha256,reviewed_content_sha256,reviewed_preferences_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256)
 SELECT gen_random_uuid(),'group',$1,'include',created_by_user_id,gen_random_uuid(),now(),reviewed_release,reviewed_installer_sha256,sha256('different'::bytea),reviewed_preferences_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256 FROM third_party_patcher_rollout_assignments WHERE id=$2`
	const install = `INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version,patcher_publication,patcher_generation,patcher_assignment_id,requested_at)
 VALUES($1,$2,gen_random_uuid()::text,'https://example.test/manifest','manifest','https://example.test/pkg',sha256($5::bytea),10,'test.example.installer','160',$6,$3,$4,now()-interval '4 hours')`
	refuse(install, delivery, enrol, generation, assignment, []byte("installer"), 2)
	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('mdm.appAutoPatch.rolloutOptIn','true',1,$1,gen_random_uuid(),now())`, actor)
	refuse(install, delivery, enrol, generation, assignment, []byte("other"), 2)
	refuse(install, delivery, enrol, generation, assignment, []byte("installer"), 1)
	refuse(install, delivery, enrol, uuid.New(), assignment, []byte("installer"), 2)
	exec(exclude, group, actor)
	refuse(install, delivery, enrol, generation, assignment, []byte("installer"), 2)
	exec(withdraw, group, actor)
	exec(conflict, group, assignment)
	refuse(install, delivery, enrol, generation, assignment, []byte("installer"), 2)
	exec(withdraw, group, actor)
	exec(install, delivery, enrol, generation, assignment, []byte("installer"), 2)
	const hold = `INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,expected_target_version,state,claimed_at,installer_delivery_id)
 VALUES(gen_random_uuid(),$1,$2,$3,gen_random_uuid(),2,'4.1.0-160','tool','update',$6,$5,clock_timestamp()-interval '3 hours',$4)`
	refuse(hold, enrol, item, generation, delivery, "active", "2.0")
	reserve := []any{enrol, item, generation, delivery, "reserved", "2.0"}
	for _, state := range []string{"active", "stopping"} {
		var present bool
		if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM third_party_patcher_enrolment_title_claims WHERE enrolment_id=$1 AND authentication_generation=$2 AND publication=1 AND patcher_label='earlier' AND state=$3 AND installer_delivery_id IS NULL)`, enrol, generation, state).Scan(&present); err != nil || !present {
			t.Fatalf("missing %s legacy hold: %v", state, err)
		}
		_, err := app.Exec(ctx, hold, reserve...)
		requireReaderSetError(t, state+" canonical bundle", err, "23505", "patcher_held_bundle", "")
		if state == "active" {
			exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=clock_timestamp() WHERE patcher_label='earlier'`)
		}
	}
	exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='released',release_reason='profile-superseded',released_at=clock_timestamp() WHERE patcher_label='earlier'`)
	refuse(hold, enrol, item, generation, delivery, "reserved", nil)
	// A second transaction cannot get past an uncommitted case-variant hold.
	for _, legacyFirst := range []bool{true, false} {
		first, second := legacyTitleHold, hold
		args, other := []any{enrol, generation}, reserve
		if !legacyFirst {
			first, second, args, other = second, first, other, args
		}
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, first, args...); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		waiter, err := app.Begin(ctx)
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if _, err = waiter.Exec(ctx, `SET LOCAL lock_timeout='250ms'`); err == nil {
			_, err = waiter.Exec(ctx, second, other...)
		}
		_ = waiter.Rollback(ctx)
		_ = tx.Rollback(ctx)
		requireReaderSetError(t, "overlapping canonical bundle", err, "55P03", "", "")
	}
	exec(hold, reserve...)
	_, err := app.Exec(ctx, legacyTitleHold, enrol, generation)
	requireReaderSetError(t, "legacy after reservation", err, "23505", "patcher_held_bundle", "")
	refuse(`UPDATE mdm_package_catalogue_items SET delivery_route='command' WHERE id=$1`, item)
	const activate = `UPDATE third_party_patcher_enrolment_title_claims SET state='active' WHERE item_id=$1`
	refuse(activate, item)
	exec(`UPDATE mdm_enterprise_application_deliveries SET verification_state='installed',acknowledged_at=now()-interval '3 hours',verified_at=now()-interval '3 hours' WHERE id=$1`, delivery)
	exec(`INSERT INTO third_party_patcher_enrolment_states(enrolment_id,authentication_generation,custody,decision_state,desired_publication,desired_catalogue_release,desired_installer_sha256,desired_preferences_sha256,preferences_acked_sha256,profiles_acknowledged_at,installer_delivery_id,observed_installation,installation_verified_at,evaluated_at,updated_at,desired_service_management_sha256,service_management_acked_sha256)
 VALUES($1,$2,'managed','eligible',2,'4.1.0-160',sha256('installer'::bytea),sha256('prefs'::bytea),sha256('prefs'::bytea),now()-interval '3 hours',$3,'managed',now()-interval '3 hours',now(),now(),sha256('service'::bytea),sha256('service'::bytea))`, enrol, generation, delivery)
	const observe = `INSERT INTO third_party_patcher_status_receipts(id,enrolment_id,authentication_generation,endpoint_id,correlation_id,correlation_epoch,observed_at,received_at,reported_state,helper_running,compliance_status,app_version,preferences_digest,receipt_digest,installer_delivery_id,publication,installer_sha256,labels_sha256,work_drained,service_management_sha256)
 SELECT $1,$2,$3,c.agent_device_id,c.id,coalesce(c.authority_epoch,c.id),statement_timestamp()-($8::integer*interval '1 hour'),clock_timestamp(),$5,$5='enabled','not-checked','160',sha256($6::bytea),sha256(uuid_send($1)),$4,2,sha256('installer'::bytea),sha256('labels'::bytea),$7,sha256('service'::bytea) FROM mdm_agent_device_correlations c WHERE c.device_channel_id='authority-test'`
	record := func(state, prefs string, drained bool) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(observe, id, enrol, generation, delivery, state, []byte(prefs), drained, 0)
		exec(`UPDATE third_party_patcher_enrolment_states SET latest_status_receipt_id=$1 WHERE enrolment_id=$2`, id, enrol)
		return id
	}
	refuse(observe, uuid.New(), enrol, generation, delivery, "enabled", []byte("prefs"), true, 0)
	stale := uuid.New()
	exec(observe, stale, enrol, generation, delivery, "enabled", []byte("prefs"), false, 2)
	exec(`UPDATE third_party_patcher_enrolment_states SET latest_status_receipt_id=$1 WHERE enrolment_id=$2`, stale, enrol)
	refuse(activate, item)
	record("enabled", "other", false)
	refuse(activate, item)
	record("enabled", "prefs", false)
	refuse(activate, item) // Summary digests alone are not acknowledgements.
	prefs := acknowledgePatcherProfile(t, h, enrol, "prefs", "prefs", 2)
	exec(`UPDATE third_party_patcher_enrolment_states SET preferences_command_id=$1, profiles_acknowledged_at=(SELECT received_at FROM mdm_command_results WHERE command_id=$1) WHERE enrolment_id=$2`, prefs, enrol)
	record("enabled", "prefs", false)
	refuse(activate, item)
	service := acknowledgePatcherProfile(t, h, enrol, "service", "service", 3)
	exec(`UPDATE third_party_patcher_enrolment_states SET service_management_command_id=$1, profiles_acknowledged_at=(SELECT received_at FROM mdm_command_results WHERE command_id=$1) WHERE enrolment_id=$2`, service, enrol)
	record("enabled", "prefs", false)
	refuse(activate, item) // Labels have not been applied.
	labels := acknowledgePatcherProfile(t, h, enrol, "labels", "labels", 4)
	exec(`UPDATE third_party_patcher_enrolment_states SET profiles_acknowledged_at=(SELECT received_at FROM mdm_command_results WHERE command_id=$1),preferences_command_id=$2 WHERE enrolment_id=$3`, labels, service, enrol)
	record("enabled", "prefs", false)
	refuse(activate, item)
	exec(`UPDATE third_party_patcher_enrolment_states SET preferences_command_id=$1 WHERE enrolment_id=$2`, prefs, enrol)
	refuseAfter := func(change, query string, args ...any) {
		t.Helper()
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		tag, err := tx.Exec(ctx, change)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("%s: %v %v", change, tag, err)
		}
		_, err = tx.Exec(ctx, query, args...)
		requireReaderSetError(t, change, err, "23514", "", "")
	}
	for _, change := range []string{
		`UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=(SELECT agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id='authority-test')`,
		`UPDATE mdm_agent_device_correlations SET agent_device_id=(SELECT agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id='authority-test'),status='high',confidence='high' WHERE device_channel_id='earlier-test'`,
		`UPDATE mdm_command_results SET status='Error' WHERE command_id=(SELECT service_management_command_id FROM third_party_patcher_enrolment_states)`,
	} {
		refuseAfter(change, activate, item)
	}
	exec(exclude, group, actor)
	refuse(activate, item)
	exec(withdraw, group, actor)
	exec(conflict, group, assignment)
	refuse(activate, item)
	exec(withdraw, group, actor)
	exec(activate, item)
	exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=clock_timestamp() WHERE item_id=$1`, item)
	exec(`WITH c AS (INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES(gen_random_uuid(),gen_random_uuid()::text,'InstallProfile','fixture',now()+interval '1 hour') RETURNING id)
 UPDATE third_party_patcher_enrolment_states SET custody='stopping',stop_requested_at=clock_timestamp(),stop_profile_command_id=c.id,stop_profile_sha256=sha256('stop'::bytea),stop_profile_acknowledged_at=clock_timestamp() FROM c WHERE enrolment_id=$1`, enrol)
	refuse(`UPDATE third_party_patcher_enrolment_title_claims SET state='released',release_reason='enrolment-reset',released_at=clock_timestamp() WHERE item_id=$1`, item)
	const release = `UPDATE third_party_patcher_enrolment_title_claims SET state='released',release_reason='status-confirmed',released_at=clock_timestamp(),released_by_status_receipt_id=$2 WHERE item_id=$1`
	refuse(release, item, record("disabled", "stop", false))
	refuse(release, item, record("disabled", "stop", true))
	const setStop = `UPDATE third_party_patcher_enrolment_states s SET stop_profile_command_id=r.command_id, stop_profile_acknowledged_at=r.received_at FROM mdm_command_results r WHERE s.enrolment_id=r.enrolment_id AND r.command_id=$1`
	exec(setStop, acknowledgePatcherProfile(t, h, enrol, "stop", "stop", 5))
	refuse(release, item, record("disabled", "stop", false))
	refuse(release, item, record("disabled", "stop", true)) // Independent stop leaves prefs installed.
	exec(setStop, acknowledgePatcherProfile(t, h, enrol, "prefs", "stop", 6))
	refuse(release, item, record("disabled", "stop", false))
	drained := record("disabled", "stop", true)
	for _, change := range []string{
		`UPDATE mdm_profile_assignments SET generation=generation+1 WHERE profile_identifier='com.brewmdm.third-party-patcher.prefs'`,
		`UPDATE mdm_profile_assignments SET effective_profile_id=NULL WHERE profile_identifier='com.brewmdm.third-party-patcher.prefs'`,
		`UPDATE mdm_command_results SET status='Error' WHERE command_id=(SELECT preferences_command_id FROM third_party_patcher_enrolment_states)`,
	} {
		refuseAfter(change, release, item, drained)
	}
	exec(release, item, drained)
	// An actual Authenticate generation change, not an operator assertion,
	// can release a reservation even without another status observation.
	exec(hold, enrol, item, generation, delivery, "reserved", "2.0")
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='authority-test'`)
	exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='released',release_reason='enrolment-reset',released_at=clock_timestamp() WHERE item_id=$1 AND state='reserved'`, item)
	var released int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM third_party_patcher_enrolment_title_claims WHERE item_id=$1 AND state='released'`, item).Scan(&released); err != nil || released != 2 {
		t.Fatalf("released claims: %d %v", released, err)
	}
}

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

func TestManagedAuthorityMigration269(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "269" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	var fresh []byte
	if !t.Run("fresh", func(t *testing.T) {
		fingerprinttest.Apply(t.Context(), t, h, target)
		verifyManagedAuthority(t, h, newPersistedReaderSetFixture(t, h))
		fresh = fingerprinttest.CatalogFingerprint(t.Context(), t, h)
	}) {
		return
	}
	t.Run("upgrade268", func(t *testing.T) {
		if index < 1 || current.Steps[index-1].ID != "268" {
			t.Fatal("missing transition from 268")
		}
		prior := fingerprinttest.SnapshotSource(t, current, index)
		if prior.HexDigest() != "6f6626753a1d10effe15d8cfaae43c2d2c48690d137791b766018cd2b0099e5a" {
			t.Fatal("wrong predecessor")
		}
		h.Reset(t)
		ctx := t.Context()
		fingerprinttest.Apply(ctx, t, h, prior)
		f := newPersistedReaderSetFixture(t, h)
		f.persist(t, "{local-homebrew-writes-reader/v1}")
		f.persist(t, "{managed-scripts-reader/v2,managed-tap-trust-reader/v1}")
		// Whole-row fingerprints include private pairing columns. Inspect with the
		// migration reader, never expand the runtime grants for a fixture.
		inspector := f
		inspector.app = h.MigrationPool()
		before := inspector.evidence(t)
		fingerprinttest.Apply(ctx, t, h, target)
		assertMigrationState(ctx, t, h, target, index+1)
		if inspector.evidence(t) != before {
			t.Fatal("prior challenge or session changed")
		}
		if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
			t.Fatal("fresh and upgraded catalogues differ")
		}
		verifyManagedAuthority(t, h, f)
	})
}

func verifyManagedAuthority(t *testing.T, h *testdb.Harness, f persistedReaderSetFixture) {
	t.Helper()
	ctx := t.Context()
	app := h.ApplicationPool()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
	refuse := func(code, sql string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, sql, args...)
		requireReaderSetError(t, "authority refusal", err, code, "", "")
	}
	var actor uuid.UUID
	if err := app.QueryRow(ctx, `SELECT enrollment_approving_owner_user_id FROM managed_endpoints WHERE id=$1`, f.deviceID).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	const revision = `INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,nonce,ciphertext,tag) VALUES('test.example.app',1,$1,decode(repeat('01',12),'hex'),'sealed',decode(repeat('02',16),'hex'))`
	exec(revision, actor)
	refuse("23505", revision, actor)
	refuse("42501", `UPDATE mdm_app_config_revisions SET ciphertext='changed'`)
	refuse("42501", `SELECT ciphertext FROM mdm_app_config_revisions`)
	exec(`SELECT bundle_identifier,revision FROM mdm_app_config_revisions`)
	enrol, generation, group := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation,platform,model_family,operating_system,os_version) VALUES('authority-test',$1,'macos','Mac','macOS','15.6')`, generation)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'authority-test','authority-test','device','topic','fixture','00',true,1)`, enrol)
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Authority group',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,'Authority group',sha256('members'::bytea),$2,now() FROM g`, group, actor)
	exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,enrolment_id,assigned_by_user_id) VALUES(gen_random_uuid(),'test.example.app',$1,$2)`, enrol, actor)
	exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,group_id,assigned_by_user_id) VALUES(gen_random_uuid(),'test.example.app',$1,$2)`, group, actor)
	refuse("23514", `INSERT INTO mdm_app_config_assignments(id,bundle_identifier,enrolment_id,group_id,assigned_by_user_id) VALUES(gen_random_uuid(),'test.example.app',$1,$2,$3)`, enrol, group, actor)
	exec(`INSERT INTO mdm_app_config_targets(enrolment_id,authentication_generation,bundle_identifier,desired_revision,ddm_conflict) VALUES($1,$2,'test.example.app',1,true)`, enrol, generation)
	refuse("23503", `UPDATE mdm_app_config_targets SET desired_revision=2`)
	for _, conflict := range []bool{true, false} {
		exec(`UPDATE mdm_app_config_targets SET ddm_conflict=$1`, conflict)
		var visible bool
		if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_app_config_targets t CROSS JOIN LATERAL mdm_app_config_material(t.intent_id) m WHERE m.ciphertext='sealed'::bytea)`).Scan(&visible); err != nil || visible == conflict {
			t.Fatalf("conflict=%t visible=%t: %v", conflict, visible, err)
		}
	}
	queue := uuid.New()
	exec(`WITH c AS (INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES(gen_random_uuid(),gen_random_uuid()::text,'Settings','BREWMDM-SEALED:ApplicationConfiguration',now()+interval '1 hour') RETURNING id)
	INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,id,1,'queued' FROM c`, queue, enrol)
	const enqueue = `INSERT INTO mdm_app_config_commands(queue_id,enrolment_id,authentication_generation,bundle_identifier,intent_id,revision) SELECT $1,enrolment_id,authentication_generation,bundle_identifier,intent_id,desired_revision FROM mdm_app_config_targets`
	exec(enqueue, queue)
	refuse("23505", enqueue, queue)
	exec(`INSERT INTO device_group_enrolment_memberships(group_id,revision,enrolment_id) VALUES($1,1,$2)`, group, enrol)
	for _, direct := range []bool{true, false} {
		exec(`UPDATE mdm_app_config_assignments SET removed_at=clock_timestamp(),removed_by_user_id=$1 WHERE (enrolment_id IS NOT NULL)=$2`, actor, direct)
		var covered bool
		if err := app.QueryRow(ctx, `SELECT app_config_still_covered($1,'test.example.app')`, enrol).Scan(&covered); err != nil || covered != direct {
			t.Fatalf("remaining cover after direct=%t: %t %v", direct, covered, err)
		}
	}
	exec(`UPDATE mdm_app_config_targets SET acknowledged_intent_id=intent_id, acknowledged_revision=desired_revision, acknowledged_at=now(), intent_id=gen_random_uuid(), desired_revision=NULL`)
	var clearing bool
	if err := app.QueryRow(ctx, `SELECT desired_revision IS NULL AND acknowledged_revision=1 AND intent_id<>acknowledged_intent_id FROM mdm_app_config_targets`).Scan(&clearing); err != nil || !clearing {
		t.Fatalf("clearing lost prior acknowledgement: %v", err)
	}
	exec(`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,'{}',$2,now(),now())`, group, actor)
	exec(`INSERT INTO device_group_enrolment_verdicts(group_id,enrolment_id,authentication_generation,group_revision,rule_digest,verdict,evaluated_at,valid_until) VALUES($1,$2,$3,1,sha256('{}'::bytea),'true',now(),now()+interval '1 hour')`, group, enrol, generation)
	for _, tc := range []struct {
		verdict string
		exit    bool
	}{{"false", true}, {"unknown", false}, {"false", false}} {
		var exit bool
		if err := app.QueryRow(ctx, `UPDATE device_group_enrolment_verdicts SET verdict=$1,evaluated_at=clock_timestamp() WHERE group_id=$2 RETURNING exit_id IS NOT NULL`, tc.verdict, group).Scan(&exit); err != nil || exit != tc.exit {
			t.Fatalf("verdict %s exit=%t: %v", tc.verdict, exit, err)
		}
	}
	refuse("42501", `SELECT * FROM device_reader_associations`)
	refuse("42501", `UPDATE device_enrollment_claims SET reader_stage=NULL`)
	refuse("42501", `INSERT INTO device_reader_occurrences(id) VALUES(gen_random_uuid())`)
	for _, set := range []string{"{managed-scripts-reader/v2,managed-tap-trust-reader/v2}", "{local-homebrew-writes-reader/v1,upgrade-safety-reader/v1,version-locking-projection-reader/v1,version-locking-visibility/v1}"} {
		_, err := f.challenge(t, set)
		requireReaderSetError(t, "unpaired challenge", err, "23514", "", "")
	}
	// Reset recreates the private composite with another OID. Assert the
	// refusal as a boolean so the cached result shape stays stable.
	var missing bool
	if err := app.QueryRow(ctx, `SELECT reader_pair_pin($1,NULL) IS NOT DISTINCT FROM NULL`, uuid.New()).Scan(&missing); err != nil || !missing {
		t.Fatalf("missing claim returned a pin: %v", err)
	}
	var tap, projection string
	if err := app.QueryRow(ctx, `SELECT policy_reader_tier(ARRAY['managed-scripts-reader/v2','managed-tap-trust-reader/v2']),policy_reader_tier(ARRAY['local-homebrew-writes-reader/v1','upgrade-safety-reader/v1','version-locking-projection-reader/v1','version-locking-visibility/v1'])`).Scan(&tap, &projection); err != nil || tap != "tap" || projection != "projection" {
		t.Fatalf("paired tiers: %q %q %v", tap, projection, err)
	}
	f.refuse(t, "{managed-scripts-reader/v3}")
	const scripts = "{local-homebrew-writes-reader/v1,managed-scripts-reader/v3,upgrade-safety-reader/v1,version-ceilings-enforcement/v1,version-locking-visibility/v1}"
	challenge := f.persist(t, scripts)
	exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) SELECT 1,instance_id,decode(repeat('01',65),'hex'),sha256('fixture'::bytea),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',now() FROM brewmdm_instance_identity`)
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES(gen_random_uuid(),1,$1,now(),1,'{}',sha256('{}'::bytea))`, actor)
	exec(`INSERT INTO policy_device_heads(device_id,highest_effective_revision) VALUES($1,1)`, f.deviceID)
	exec(`INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest,reader_capability_set_digest) VALUES($1,1,1,1,date_trunc('second',now()),sha256('p'::bytea),sha256('e'::bytea),'fixture',sha256('fixture'::bytea),sha256('readers'::bytea))`, f.deviceID)
	exec(`INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,1,1,now())`, f.deviceID)
	const issue = `INSERT INTO policy_reader_issuances(device_id,effective_revision,session_id,instance_id,tier) SELECT s.device_id,1,s.id,i.instance_id,'scripts' FROM device_sessions s CROSS JOIN brewmdm_instance_identity i WHERE s.authentication_challenge_id=$1`
	refuse("23514", issue, challenge)
	exec(`INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,endpoint_update_variant,device_identity_custody,status,created_at,expires_at) SELECT gen_random_uuid(),device_id,id,sha256(uuid_send(id)),sha256(uuid_send(device_id)),public_key,sha256(public_key),'Test Mac','test','system-keychain-root-helper/v1','approved',now(),now()+interval '1 hour' FROM device_keys WHERE device_id=$1`, f.deviceID)
	exec(`INSERT INTO managed_script_readiness(device_id,instance_id) SELECT $1,instance_id FROM brewmdm_instance_identity`, f.deviceID)
	exec(`UPDATE managed_script_readiness SET inspection_digest=sha256('test'::bytea) WHERE device_id=$1`, f.deviceID)
	exec(`UPDATE managed_script_readiness SET inspection_digest=NULL,publication_id=gen_random_uuid(),first_acknowledged_at=now() WHERE device_id=$1`, f.deviceID)
	exec(issue, challenge)
	source := uuid.New()
	exec(`INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Test script',$2,now(),1)`, source, actor)
	exec(`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at) VALUES($1,1,'zsh','daemon-non-root','fixture','[]',1000,1000,$2,now())`, source, actor)
	const permit = `INSERT INTO managed_script_permits(device_id,effective_revision,script_id,source_id,script_revision,purpose,trigger_kind,expires_at) VALUES($1,1,$2,$2,1,$3,'assignment',now()+interval '1 minute')`
	refuse("23514", permit, f.deviceID, source, "attribute")
	exec(permit, f.deviceID, source, "library")
	definition, attribute := uuid.New(), uuid.New()
	exec(`WITH published AS (INSERT INTO custom_attribute_definition_sets(id,revision,canonical_document,created_by_user_id,created_at) VALUES(gen_random_uuid(),1,convert_to(jsonb_build_object('definitions',jsonb_build_array(jsonb_build_object('definitionId',$2::uuid,'valueType','integer')))::text,'UTF8'),$1,now()) RETURNING id)
 INSERT INTO custom_attribute_scripts(definition_id,revision,script_id,set_id,interpreter,body,interval_seconds,timeout_milliseconds,output_bytes_per_stream,created_at) SELECT $2,1,$3,id,'zsh','fixture',3600,1000,1000,now() FROM published`, actor, definition, attribute)
	const typed = `INSERT INTO managed_script_permits(device_id,effective_revision,script_id,source_id,script_revision,purpose,trigger_kind,expires_at,definition_id,value_type,interval_seconds) VALUES($1,1,$2,$2,1,'attribute','assignment',now()+interval '1 minute',$3,$4,3600)`
	refuse("23514", typed, f.deviceID, attribute, definition, "boolean")
	exec(typed, f.deviceID, attribute, definition, "integer")
	refuse("23514", `INSERT INTO managed_script_attempts(device_id,effective_revision,script_id,script_revision,purpose,run_id,started_at,result_digest,result_body) VALUES($1,1,$2,1,'library',gen_random_uuid(),date_trunc('second',now()),sha256('result'::bytea),'result')`, f.deviceID, attribute)
	const result = `INSERT INTO managed_script_attempts(device_id,effective_revision,script_id,script_revision,purpose,run_id,started_at,result_digest,result_body) VALUES($1,1,$2,1,'library',$3,date_trunc('second',now()),sha256('result'::bytea),'result')`
	run := uuid.New()
	exec(result, f.deviceID, source, run)
	refuse("23505", result, f.deviceID, source, run)
	refuse("23505", result, f.deviceID, source, uuid.New())
	exec(`UPDATE policy_device_heads SET highest_effective_revision=2 WHERE device_id=$1`, f.deviceID)
	refuse("23514", result, f.deviceID, source, uuid.New())
	t.Run("ruleContinuity", func(t *testing.T) { verifyRuleContinuity269(t, app, actor, enrol, generation) })
	t.Run("pairedProjection", func(t *testing.T) { verifyPairedProjection269(t, app, actor, enrol, generation) })
	t.Run("readerSessionBinding", func(t *testing.T) { verifyReaderSessionBinding269(t, f, scripts) })
}

func verifyReaderSessionBinding269(t *testing.T, f persistedReaderSetFixture, scripts string) {
	ctx := t.Context()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, f.app, sql, args...) }
	// A lifecycle replacement has a valid issuance source, but it did not
	// authenticate any protected reader set. Start from a historical reader.
	prior := f.persist(t, "{managed-scripts-reader/v2}")
	op, next := uuid.New(), uuid.New()
	exec(`INSERT INTO device_key_rotation_operations(id,device_id,current_key_id,new_key_id,initiating_session_id,
		proposed_public_key,proposed_key_fingerprint,initiation_body_digest,expected_authority_version,expected_generation,status,created_at,expires_at)
		SELECT $1,device_id,key_id,$2,id,material,sha256(material),sha256(uuid_send($1)),1,1,'pending',now(),now()+interval '1 hour'
		FROM device_sessions CROSS JOIN (SELECT decode(repeat('02',65),'hex') AS material) fixture WHERE authentication_challenge_id=$3`, op, next, prior)
	exec(`UPDATE device_sessions SET status='revoked',revoked_at=now() WHERE device_id=$1 AND status='active'`, f.deviceID)
	exec(`UPDATE device_keys SET status='revoked',revoked_at=now() WHERE id=$1`, f.keyID)
	exec(`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
		SELECT new_key_id,device_id,2,proposed_public_key,'active',now() FROM device_key_rotation_operations WHERE id=$1`, op)
	f.keyID = next
	const rotation = `INSERT INTO device_sessions(id,device_id,key_id,lifecycle_operation_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,$3,$4,$5::text::text[],sha256(uuid_send($1)),'active',now(),now(),now()+interval '1 hour',now()+interval '2 hours')`
	for _, set := range []string{scripts, "{local-homebrew-writes-reader/v1,upgrade-safety-reader/v1,version-locking-projection-reader/v1,version-locking-visibility/v1}", "{managed-scripts-reader/v2,managed-tap-trust-reader/v2}"} {
		_, err := f.app.Exec(ctx, rotation, uuid.New(), f.deviceID, next, op, set)
		// The tap intent fence is independent and cannot stand in for this check.
		requireReaderSetError(t, "rotation with "+set, err, "23514", "reader_session_binding", "")
	}
	replacement := uuid.New()
	exec(rotation, replacement, f.deviceID, next, op, "{}")
	exec(`UPDATE device_key_rotation_operations SET status='completed',completed_at=now(),request_fingerprint=sha256(uuid_send($1)),receipt='{}',replacement_session_id=$2 WHERE id=$1`, op, replacement)
	var ordinary bool
	if err := f.app.QueryRow(ctx, `SELECT authentication_challenge_id IS NULL AND lifecycle_operation_id=$2 AND cardinality(reader_capabilities)=0 FROM device_sessions WHERE id=$1`, replacement, op).Scan(&ordinary); err != nil || !ordinary {
		t.Fatalf("ordinary rotation: %v", err)
	}

	// The issuer inserts the session before consuming the challenge in the
	// same transaction. An unconsumed challenge must not survive commit.
	challenge := uuid.New()
	exec(`INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,reader_capabilities,purpose,status,issued_at,expires_at)
		VALUES($1,$2,$3,sha256(uuid_send($1)),sha256(uuid_send($2)),$4::text::text[],'device-session','pending',now(),now()+interval '1 hour')`, challenge, f.deviceID, next, scripts)
	requireReaderSetError(t, "protected challenge downgrade", f.session(t, challenge, "{}"), "23514", "", "")
	pendingErr := f.session(t, challenge, scripts)
	if pendingErr == nil {
		t.Error("protected session committed without challenge consumption")
		return
	}
	requireReaderSetError(t, "pending challenge", pendingErr, "23514", "reader_session_binding", "")
	tx, err := f.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		SELECT gen_random_uuid(),device_id,key_id,id,reader_capabilities,sha256(uuid_send(id)),'active',now(),now(),now()+interval '1 hour',now()+interval '2 hours' FROM device_authentication_challenges WHERE id=$1`, challenge); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_authentication_challenges SET status='consumed',consumed_at=now() WHERE id=$1`, challenge); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var bound bool
	if err := f.app.QueryRow(ctx, `SELECT s.reader_capabilities=c.reader_capabilities AND c.status='consumed' AND c.purpose='device-session'
		FROM device_sessions s JOIN device_authentication_challenges c ON c.id=s.authentication_challenge_id WHERE c.id=$1`, challenge).Scan(&bound); err != nil || !bound {
		t.Fatalf("consumed reader session: %v", err)
	}
}

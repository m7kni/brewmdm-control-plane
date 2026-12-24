package schema_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupbinding"
)

// Exercise the SQL boundary only. The proposal hash and signed transport here
// are synthetic, not proof of signature verification or Mac installation.
func verifyPairedProjection269(t *testing.T, app *pgxpool.Pool, actor, enrol, generation uuid.UUID) {
	verifyPairedProjection(t, app, actor, enrol, generation, false)
}

func verifyPairedProjection(t *testing.T, app *pgxpool.Pool, actor, enrol, generation uuid.UUID, confirm bool) {
	ctx := t.Context()
	claim, device, key, challenge, occurrence := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	profile, assignment, receipt, action := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	config, activation := uuid.New(), uuid.New()
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	staging := tx
	defer func() { _ = staging.Rollback(ctx) }()
	one := func(sql string, args ...any) {
		t.Helper()
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("paired fixture %s: %v %v", sql, tag, err)
		}
	}
	expect := func(want bool, sql string, args ...any) {
		t.Helper()
		var got bool
		if err := tx.QueryRow(ctx, sql, args...).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: got %t want %t: %v", sql, got, want, err)
		}
	}
	if locked, err := mdm.TryLockDeviceChannel(ctx, tx, "authority-test"); err != nil || !locked {
		t.Fatalf("stage channel lock: %v", err)
	}
	one(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrol)
	one(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,'test.example.reader',gen_random_uuid(),'fixture',sha256('fixture'::bytea),ARRAY['com.example.payload'],'raw_upload')`, profile)
	one(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin)
 VALUES($1,'configuration','com.apple.configuration.legacy','test.example.config','profile_route')`, config)
	one(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin)
 VALUES($1,'activation','com.apple.activation.simple',CASE WHEN $2 THEN 'test.example.config.activation' ELSE 'test.example.activation' END,'profile_route')`, activation, confirm)
	declarations := []uuid.UUID{config, activation}
	if confirm {
		asset := uuid.New()
		one(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin)
 VALUES($1,'asset','com.apple.asset.data','test.example.asset','profile_route')`, asset)
		declarations = append(declarations, asset)
	}
	for _, id := range declarations {
		one(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) SELECT gen_random_uuid(),id,
     CASE WHEN declaration_class='asset' THEN jsonb_build_object('Reference',jsonb_build_object('DataURL','https://assets.example.test/mdm/v1/profiles/'||$3::uuid::text))
     WHEN declaration_class='configuration' AND $2 THEN '{"ProfileAssetReference":"test.example.asset"}'::jsonb
     WHEN declaration_class='configuration' THEN '{"ProfileURL":"https://assets.example.test/profile"}'::jsonb
     ELSE '{"StandardConfigurations":["test.example.config"]}'::jsonb END FROM mdm_declarations WHERE id=$1`, id, confirm, profile)
		one(`UPDATE mdm_declarations SET current_revision_id=(SELECT id FROM mdm_declaration_revisions WHERE declaration_id=$1) WHERE id=$1`, id)
		one(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$2)`, id, enrol)
	}
	one(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,
    desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id)
 VALUES($1,$2,'test.example.reader',$3,$3,true,'declarative','declarative','declarative_eligible',sha256('route'::bytea),1,'effective',$4)`, assignment, enrol, profile, config)
	one(`INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,
     actor_user_id,actor_session_id,authority,desired_profile_id,desired_present,authorised_profile_set_digest)
 VALUES($1,sha256(uuid_send($1)),sha256('intent'::bytea),$2,1,$3,gen_random_uuid(),'native_owner',$4,true,sha256('profile'::bytea))`, receipt, assignment, actor, profile)
	one(`UPDATE mdm_profile_assignments SET authority_receipt_id=$2 WHERE id=$1`, assignment, receipt)
	one(`INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state,asset_server_token)
 SELECT $1,$2,1,'declarative_apply',$3,$4,server_token,'acknowledged',
 (SELECT r.server_token FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.identifier='test.example.asset')
 FROM mdm_declaration_revisions WHERE declaration_id=$4`, action, assignment, profile, config)
	one(`INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,
 proposed_name,endpoint_update_variant,device_identity_custody,status,key_possession_verified_at,created_at,expires_at)
 SELECT $1,$2,$3,sha256(uuid_send($1)),sha256(uuid_send($2)),material,sha256(material),'Paired fixture','test',
 'system-keychain-root-helper/v1','approved',now(),now()-interval '1 minute',now()+interval '1 hour'
 FROM (SELECT decode('04','hex')||sha256(uuid_send($2))||sha256(uuid_send($3)) AS material) f`, claim, device, key)
	if confirm {
		if _, err := tx.Exec(ctx, `SAVEPOINT ordinary`); err != nil {
			t.Fatal(err)
		}
	}
	one(`INSERT INTO device_enrollment_approvals(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint)
 VALUES(gen_random_uuid(),$1,$2,'approved',now(),sha256(uuid_send($1)),sha256('approve'::bytea))`, claim, actor)
	// Reconstruct the held selection from the fixture records, never from the
	// challenge or from the private claim column.
	held := `WITH held AS (SELECT ROW($2::uuid,i.instance_id,sha256(c.public_key),a.receipt_id,NULL,NULL,
 sha256(convert_to(d.device_channel_id,'UTF8')),e.id,d.authentication_generation,m.id,m.generation,
 m.authority_receipt_id,x.id,p.id,NULL,NULL,sha256(convert_to(p.profile_identifier,'UTF8')),p.profile_uuid,p.raw_sha256,
 cr.declaration_id,cr.id,sha256(convert_to(cr.server_token,'UTF8')),ar.declaration_id,ar.id,sha256(convert_to(ar.server_token,'UTF8')),
 asset.declaration_id,asset.id,sha256(convert_to(asset.server_token,'UTF8')),1)::device_reader_stage AS pin
 FROM device_enrollment_claims c JOIN device_enrollment_approvals a ON a.claim_id=c.id CROSS JOIN brewmdm_instance_identity i
 JOIN mdm_profile_assignments m ON m.id=$3 JOIN mdm_profiles p ON p.id=m.desired_profile_id
 JOIN mdm_profile_route_actions x ON x.assignment_id=m.id AND x.action='declarative_apply' JOIN mdm_enrolments e ON e.id=m.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id JOIN mdm_declaration_revisions cr ON cr.declaration_id=m.profile_declaration_id
 JOIN mdm_declaration_revisions ar ON ar.declaration_id=$4
 LEFT JOIN mdm_declaration_revisions asset ON asset.server_token=x.asset_server_token WHERE c.id=$1) `
	if !confirm {
		held = strings.Replace(held, ",1)::device_reader_stage", ",0)::device_reader_stage", 1)
	}
	if confirm {
		expect(false, held+`SELECT stage_reader_pair($1,NULL,pin) FROM held`, claim, occurrence, assignment, activation)
		if _, err := tx.Exec(ctx, `ROLLBACK TO ordinary`); err != nil {
			t.Fatal(err)
		}
		one(`INSERT INTO device_enrollment_approvals(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint,reader_occurrence_id,reader_actor_session_id)
 VALUES(gen_random_uuid(),$1,$2,'approved',now(),sha256(uuid_send($1)),sha256(uuid_send($3)),$3,gen_random_uuid())`, claim, actor, occurrence)
		const stage = `SELECT stage_reader_pair($1,NULL,pin) FROM held`
		expect(false, held+stage, claim, occurrence, assignment, activation)
		one(`INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,asset_server_token,state,profile_list_ownership)
 SELECT gen_random_uuid(),assignment_id,generation,'declarative_observation',profile_id,declaration_id,declaration_server_token,asset_server_token,'acknowledged','declarative_managed'
 FROM mdm_profile_route_actions WHERE id=$1`, action)
		one(`WITH cmd AS (INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES(gen_random_uuid(),gen_random_uuid()::text,'ProfileList','list',now()+interval '1 hour') RETURNING *),
 q AS (INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) SELECT gen_random_uuid(),$1,id,1,'acknowledged',clock_timestamp(),1 FROM cmd RETURNING *),
 result AS (INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) SELECT id,enrolment_id,command_id,'Acknowledged','list' FROM q)
 INSERT INTO mdm_profile_command_ownership(queue_id,assignment_id,generation,action_id,profile_id,declaration_id,command_uuid)
 SELECT q.id,x.assignment_id,x.generation,x.id,x.profile_id,x.declaration_id,cmd.command_uuid FROM q CROSS JOIN cmd CROSS JOIN mdm_profile_route_actions x WHERE x.assignment_id=$2 AND x.action='declarative_observation'`, enrol, assignment)
		const report = `WITH items AS (SELECT d.declaration_class||'s' AS category,jsonb_build_array(jsonb_build_object('identifier',d.identifier,'server-token',r.server_token,'valid','valid','active',true)) AS entries
 FROM mdm_declarations d JOIN mdm_declaration_revisions r ON d.current_revision_id=r.id WHERE d.identifier LIKE 'test.example.%' AND ($3 OR d.declaration_class<>'asset')),
 rep AS (INSERT INTO mdm_declaration_status_reports(id,enrolment_id,authentication_generation,report,report_digest)
 SELECT gen_random_uuid(),$1,$2,jsonb_object_agg(category,entries),sha256(uuid_send(gen_random_uuid())) FROM items RETURNING *)
 INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id)
 SELECT enrolment_id,'management.declarations','management.declarations',report,received_at,id FROM rep`
		for _, bad := range []struct {
			generation uuid.UUID
			asset      bool
		}{{uuid.New(), true}, {generation, false}} {
			one(report, enrol, bad.generation, bad.asset)
			expect(false, held+stage, claim, occurrence, assignment, activation)
			one(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrol)
		}
		contradiction := strings.Replace(report, "'active',true", "'active',true,'reasons',jsonb_build_array(jsonb_build_object('code','Error.InvalidPayload'))", 1)
		one(contradiction, enrol, generation, true)
		expect(false, held+stage, claim, occurrence, assignment, activation)
		one(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrol)
		one(report, enrol, generation, true)
		expect(false, strings.Replace(held, ",1)::device_reader_stage", ",2)::device_reader_stage", 1)+stage, claim, occurrence, assignment, activation)
		expect(false, strings.Replace(held, "asset.declaration_id,asset.id", "asset.declaration_id,gen_random_uuid()", 1)+stage, claim, occurrence, assignment, activation)
		expect(false, held+`SELECT stage_reader_pair($1,NULL,pin) FROM held`, claim, uuid.New(), assignment, activation)
		expect(false, held+`SELECT stage_reader_pair($1,gen_random_uuid(),pin) FROM held`, claim, occurrence, assignment, activation)
	}
	expect(true, held+`SELECT stage_reader_pair($1,NULL,pin) FROM held`, claim, occurrence, assignment, activation)
	const issue = `SELECT issue_reader_pair_challenge($1,$2,$3,sha256(uuid_send($3)),sha256('proposal'::bytea),now(),now()+interval '1 hour')`
	expect(false, issue, claim, uuid.New(), challenge)
	expect(true, issue, claim, occurrence, challenge)
	expect(true, `SELECT is_reader_pair_challenge($1,$2,$3)`, challenge, device, key)
	expect(true, held+`SELECT reader_pair_pin($1,$5) IS NOT DISTINCT FROM pin FROM held`, claim, occurrence, assignment, activation, challenge)
	if confirm {
		if _, err := tx.Exec(ctx, `SAVEPOINT withdraw`); err != nil {
			t.Fatal(err)
		}
		one(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id)
 SELECT enrolment_id,status_item,'management.declarations[unavailable]','null',observed_at,report_id FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrol)
		expect(true, `SELECT reader_pair_pin($1,$2) IS NOT DISTINCT FROM NULL`, claim, challenge)
		expect(false, issue, claim, occurrence, uuid.New())
		one(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations[unavailable]'`, enrol)
		expect(true, held+`SELECT reader_pair_pin($1,$5) IS NOT DISTINCT FROM pin FROM held`, claim, occurrence, assignment, activation, challenge)
		one(`UPDATE device_enrollment_approvals SET reader_withdrawn_at=clock_timestamp() WHERE claim_id=$1 AND reader_occurrence_id=$2`, claim, occurrence)
		expect(true, `SELECT reader_pair_pin($1,$2) IS NOT DISTINCT FROM NULL`, claim, challenge)
		expect(false, issue, claim, occurrence, uuid.New())
		expect(false, `SELECT stage_reader_pair($1,gen_random_uuid(),NULL)`, claim)
		expect(true, `SELECT stage_reader_pair($1,$2,NULL)`, claim, occurrence)
		expect(false, held+`SELECT stage_reader_pair($1,NULL,pin) FROM held`, claim, occurrence, assignment, activation)
		expect(true, `SELECT is_reader_pair_challenge($1,$2,$3)`, challenge, device, key)
		if _, err := tx.Exec(ctx, `ROLLBACK TO withdraw`); err != nil {
			t.Fatal(err)
		}
	}
	one(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,'Paired fixture','test','active',$2,now(),'macos','/opt/homebrew')`, device, actor)
	one(`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
 SELECT reserved_key_id,reserved_device_id,1,public_key,'active',now() FROM device_enrollment_claims WHERE id=$1`, claim)
	one(`INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES(gen_random_uuid(),$1,$2,$3,sha256(uuid_send($3)),'active',now(),now(),now()+interval '1 hour',now()+interval '2 hours')`, device, key, challenge)
	one(`INSERT INTO device_authority_receipts(idempotency_digest,operation,claim_id,device_id,key_id,session_id,device_authority_version,
 expected_policy_key_epoch,request_fingerprint,receipt,created_at)
 SELECT sha256(uuid_send($1)),'claim-consumption',$1,device_id,key_id,id,1,1,sha256(uuid_send($2)),'{}',created_at FROM device_sessions WHERE authentication_challenge_id=$2`, claim, challenge)
	one(`SELECT id FROM device_enrollment_claims WHERE id=$1 FOR UPDATE`, claim)
	one(`SELECT id FROM device_authentication_challenges WHERE id=$1 FOR UPDATE`, challenge)
	one(held+`SELECT complete_reader_pair($1,$5,pin) FROM held`, claim, occurrence, assignment, activation, challenge)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// A committed association without live correlation is insufficient. Mint
	// only under the same endpoint and channel fences as the issuing reader.
	tx, err = app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	one(`SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, device)
	if locked, err := mdm.TryLockDeviceChannel(ctx, tx, "authority-test"); err != nil || !locked {
		t.Fatalf("mint channel lock: %v", err)
	}
	expect(false, `SELECT reader_pair_matches($1,$2,$3)`, device, enrol, generation)
	one(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),'authority-test',$1,'verified','verified','{}',sha256('{}'::bytea),now())`, device)
	binding, eligibility, err := setupbinding.Probe(ctx, tx, pgtype.UUID{Bytes: device, Valid: true})
	if err != nil || eligibility != setupbinding.Eligible || binding.Enrolment.Bytes != enrol || binding.Generation.Bytes != generation {
		t.Fatalf("ineligible paired target: %v %v", eligibility, err)
	}
	expect(true, `SELECT reader_pair_matches($1,$2,$3)`, device, enrol, generation)
	expect(false, `SELECT reader_pair_matches($1,$2,$3)`, device, enrol, uuid.New())
	const projection = `{local-homebrew-writes-reader/v1,upgrade-safety-reader/v1,version-locking-projection-reader/v1,version-locking-visibility/v1}`
	mint, session := uuid.New(), uuid.New()
	one(`INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,reader_capabilities,purpose,status,issued_at,expires_at,consumed_at,setup_enrolment_id,setup_authentication_generation)
 VALUES($1,$2,$3,sha256(uuid_send($1)),sha256('request'::bytea),$4::text::text[],'device-session','consumed',now(),now()+interval '1 hour',now(),$5,$6)`, mint, device, key, projection, enrol, generation)
	one(`INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
 SELECT $1,device_id,key_id,id,reader_capabilities,sha256(uuid_send($1)),'active',now(),now(),now()+interval '1 hour',now()+interval '2 hours' FROM device_authentication_challenges WHERE id=$2`, session, mint)
	one(`INSERT INTO policy_device_heads(device_id,highest_effective_revision) VALUES($1,1)`, device)
	one(`INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest,reader_capability_set_digest)
 VALUES($1,1,1,1,now(),sha256('none'::bytea),sha256('envelope'::bytea),'fixture',sha256('fixture'::bytea),sha256('projection'::bytea))`, device)
	one(`INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,1,1,now())`, device)
	one(`INSERT INTO policy_setup_deliveries(delivery_id,endpoint_id,effective_revision,enrolment_id,authentication_generation,delivered_at) VALUES(gen_random_uuid(),$1,1,$2,$3,now())`, device, enrol, generation)
	one(`INSERT INTO policy_reader_issuances(device_id,effective_revision,session_id,instance_id,tier,enrolment_id,authentication_generation,projection)
 SELECT $1,1,$2,instance_id,'projection',$3,$4,'none' FROM brewmdm_instance_identity`, device, session, enrol, generation)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_reader_issuances WHERE device_id=$1 AND session_id=$2 AND tier='projection' AND projection='none' AND enrolment_id=$3 AND authentication_generation=$4)
 AND EXISTS(SELECT 1 FROM device_enrollment_claims WHERE id=$5 AND status='consumed')
 AND EXISTS(SELECT 1 FROM device_authentication_challenges WHERE id=$6 AND status='consumed')`, device, session, enrol, generation, claim, challenge).Scan(&ok); err != nil || !ok {
		t.Fatalf("paired commit missing: %v", err)
	}
	if confirm {
		// A lost reply is recovered from the original receipt, not by consuming again.
		_, err := app.Exec(ctx, held+`SELECT complete_reader_pair($1,$5,pin) FROM held`, claim, occurrence, assignment, activation, challenge)
		requireReaderSetError(t, "second consumption", err, "23514", "", "")
		if err := app.QueryRow(ctx, `SELECT count(*)=1 FROM device_authority_receipts r JOIN device_sessions s ON r.session_id=s.id WHERE r.claim_id=$1 AND s.authentication_challenge_id=$2`, claim, challenge).Scan(&ok); err != nil || !ok {
			t.Fatalf("completion receipt after retry: %v %v", ok, err)
		}
		const scripts = "{local-homebrew-writes-reader/v1,managed-scripts-reader/v3,upgrade-safety-reader/v1,version-ceilings-enforcement/v1,version-locking-visibility/v1}"
		verifyReaderSessionBinding269(t, persistedReaderSetFixture{app: app, deviceID: device, keyID: key}, scripts)
		if err := app.QueryRow(ctx, `SELECT id FROM device_keys WHERE device_id=$1 AND generation=2 AND status='active'`, device).Scan(&key); err != nil {
			t.Fatal(err)
		}
		if err := app.QueryRow(ctx, `SELECT reader_pair_matches($1,$2,$3)`, device, enrol, generation).Scan(&ok); err != nil || !ok {
			t.Fatalf("pair lost after rotation: %v %v", ok, err)
		}
		_, err = app.Exec(ctx, `UPDATE device_enrollment_approvals SET reader_actor_session_id=gen_random_uuid() WHERE claim_id=$1`, claim)
		requireReaderSetError(t, "replace confirmation", err, "23514", "", "")
		mustExec(ctx, t, app, `UPDATE device_enrollment_approvals SET reader_withdrawn_at=clock_timestamp() WHERE claim_id=$1 AND reader_occurrence_id=$2`, claim, occurrence)
		if err := app.QueryRow(ctx, `SELECT reader_pair_matches($1,$2,$3)`, device, enrol, generation).Scan(&ok); err != nil || ok {
			t.Fatalf("withdrawn pair: %v %v", ok, err)
		}
		_, err = app.Exec(ctx, `UPDATE device_enrollment_approvals SET reader_withdrawn_at=NULL WHERE claim_id=$1`, claim)
		requireReaderSetError(t, "restore withdrawn approval", err, "23514", "", "")
	}
	ordinary := persistedReaderSetFixture{app: app, deviceID: device, keyID: key}
	id := ordinary.persist(t, "{}")
	if err := app.QueryRow(ctx, `SELECT is_reader_pair_challenge($1,$2,$3)`, id, device, key).Scan(&ok); err != nil || ok {
		t.Fatalf("ordinary challenge changed kind: %v", err)
	}
}

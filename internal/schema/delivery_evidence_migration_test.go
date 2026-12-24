package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeliveryEvidenceMigration272(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "272" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	f := seedDeliveryEvidence(t, h)
	f.verify(t, h)
	if index < 1 || current.Steps[index-1].ID != "271" || current.Steps[index].ToDigest != target.HexDigest() {
		t.Fatal("missing delivery evidence transition")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	if prior.HexDigest() != "641682f0b47fcd15412eb957c047a361b7282ff7b8b9010e1c0e1e1de6eaf4d1" {
		t.Fatal("wrong delivery evidence predecessor")
	}
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	f = seedDeliveryEvidence(t, h)
	legacy := f.approve(t, h)
	mustExec(ctx, t, h.ApplicationPool(), `UPDATE device_enrollment_approvals SET reader_withdrawn_at=now() WHERE claim_id=$1`, legacy)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	var preserved bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT reader_withdrawn_at IS NOT NULL AND reader_withdrawal_digest IS NULL FROM device_enrollment_approvals WHERE claim_id=$1`, legacy).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("legacy withdrawal changed: %v", err)
	}
	f.verify(t, h)
}

type deliveryEvidenceFixture struct{ actor, session, claim, device, script, group, refresh uuid.UUID }

func seedDeliveryEvidence(t *testing.T, h *testdb.Harness) deliveryEvidenceFixture {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	f := deliveryEvidenceFixture{session: uuid.New(), device: newPersistedReaderSetFixture(t, h).deviceID, script: uuid.New(), group: uuid.New(), refresh: uuid.New()}
	if err := app.QueryRow(ctx, `SELECT enrollment_approving_owner_user_id FROM managed_endpoints WHERE id=$1`, f.device).Scan(&f.actor); err != nil {
		t.Fatal(err)
	}
	f.claim = f.approve(t, h)
	mustExec(ctx, t, app, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',sha256('session'),sha256('csrf'),now(),now()+interval '1 hour',now()+interval '2 hours')`, f.session, f.actor)
	mustExec(ctx, t, app, `WITH g AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Example',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,'Example',sha256('members'),$2,now() FROM g`, f.group, f.actor)
	mustExec(ctx, t, app, `INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Example',$2,now(),1)`, f.script, f.actor)
	mustExec(ctx, t, app, `INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
 VALUES($1,1,'zsh','signed-in-user','true','[]',1000,100,$2,now())`, f.script, f.actor)
	mustExec(ctx, t, app, `INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,assigned_by_user_id,assigned_at) VALUES(gen_random_uuid(),$1,$2,'once',$3,now())`, f.script, f.group, f.actor)
	mustExec(ctx, t, app, `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','available',now(),now(),now())`, f.refresh)
	mustExec(ctx, t, app, `INSERT INTO advisory_notification_events(id,refresh_id,event_type) VALUES(gen_random_uuid(),$1,'vulnerability.critical-found')`, f.refresh)
	return f
}

func (f deliveryEvidenceFixture) approve(t *testing.T, h *testdb.Harness) uuid.UUID {
	t.Helper()
	ctx, claim := t.Context(), uuid.New()
	// Seed the spent occurrence as the migration owner; the application cannot mint it directly.
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO device_reader_occurrences(id) VALUES($1)`, claim)
	mustExec(ctx, t, h.ApplicationPool(), `INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,
 proposed_name,endpoint_update_variant,device_identity_custody,status,key_possession_verified_at,created_at,expires_at)
 SELECT $1,gen_random_uuid(),gen_random_uuid(),sha256(uuid_send($1)),sha256(uuid_send(gen_random_uuid())),material,sha256(material),'Example','test',
 'system-keychain-root-helper/v1','approved',now(),now()-interval '1 minute',now()+interval '1 hour'
 FROM (SELECT decode('04','hex')||sha256(uuid_send($1))||sha256(uuid_send($1)) AS material) f`, claim)
	mustExec(ctx, t, h.ApplicationPool(), `INSERT INTO device_enrollment_approvals(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint,reader_occurrence_id,reader_actor_session_id)
 VALUES(gen_random_uuid(),$1,$2,'approved',now(),sha256(uuid_send($1)),sha256('decision'),$1,$3)`, claim, f.actor, f.session)
	return claim
}

func (f deliveryEvidenceFixture) verify(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	_, err := app.Exec(ctx, `UPDATE device_enrollment_approvals SET reader_withdrawn_at=now() WHERE claim_id=$1`, f.claim)
	if err == nil {
		t.Fatal("withdrawal without actor or replay key succeeded")
	}
	requireCheckViolation(t, err)
	const withdraw = `UPDATE device_enrollment_approvals SET reader_withdrawn_at=now(),reader_withdrawal_digest=sha256(uuid_send($2)),
 reader_withdrawal_fingerprint=sha256('withdraw'),reader_withdrawal_owner_user_id=$3,reader_withdrawal_session_id=$4 WHERE claim_id=$1`
	key := uuid.New()
	_, err = app.Exec(ctx, withdraw, f.claim, key, uuid.New(), f.session)
	requireCheckViolation(t, err)
	_, err = app.Exec(ctx, withdraw, f.claim, key, f.actor, uuid.New())
	requireCheckViolation(t, err)
	// A matching, active general session must not turn an Admin into an Owner.
	admin, adminSession := uuid.New(), uuid.New()
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'admin','active')`, admin)
	mustExec(ctx, t, app, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',sha256('admin-session'),sha256('admin-csrf'),now(),now()+interval '1 hour',now()+interval '2 hours')`, adminSession, admin)
	_, err = app.Exec(ctx, withdraw, f.claim, key, admin, adminSession)
	requireCheckViolation(t, err)
	other := f.approve(t, h)
	_, err = app.Exec(ctx, withdraw, other, f.claim, f.actor, f.session)
	requireReaderSetError(t, "decision key reused", err, "23505", "", "")
	mustExec(ctx, t, app, withdraw, f.claim, key, f.actor, f.session)
	_, err = app.Exec(ctx, withdraw, other, key, f.actor, f.session)
	requireReaderSetError(t, "withdrawal key reused", err, "23505", "", "")
	_, err = app.Exec(ctx, withdraw, f.claim, uuid.New(), f.actor, f.session)
	requireCheckViolation(t, err)
	_, err = app.Exec(ctx, `UPDATE device_enrollment_approvals SET reader_withdrawal_fingerprint=sha256('changed') WHERE claim_id=$1`, f.claim)
	requireCheckViolation(t, err)
	var ok bool
	if err := app.QueryRow(ctx, `SELECT reader_occurrence_id=$1 AND request_fingerprint=sha256('decision') AND idempotency_digest=sha256(uuid_send($1))
 AND reader_withdrawal_fingerprint=sha256('withdraw') AND reader_withdrawal_owner_user_id=$3 AND reader_withdrawal_session_id=$4 AND reader_withdrawn_at>=decided_at
 FROM device_enrollment_approvals WHERE reader_withdrawal_digest=sha256(uuid_send($2))`, f.claim, key, f.actor, f.session).Scan(&ok); err != nil || !ok {
		t.Fatalf("withdrawal replay changed: %v", err)
	}
	token, use := uuid.New(), uuid.New()
	mustExec(ctx, t, app, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'fixture',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, f.actor)
	mustExec(ctx, t, app, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,occurred_at,request_operation)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],now(),'POST /api/v1/device-enrollment/claims/{claimId}/approve')`, use, f.actor, token)
	const agent = `UPDATE device_enrollment_approvals SET reader_withdrawn_at=now(),reader_withdrawal_digest=sha256('agent'),reader_withdrawal_fingerprint=sha256('request'),reader_withdrawal_owner_user_id=$2,reader_withdrawal_agent_use_id=$3 WHERE claim_id=$1`
	// A claimed scope on an audit event is not a current token grant.
	_, err = app.Exec(ctx, agent, other, f.actor, use)
	requireCheckViolation(t, err)
	mustExec(ctx, t, app, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	_, err = app.Exec(ctx, agent, other, uuid.New(), use)
	requireCheckViolation(t, err)
	mustExec(ctx, t, app, agent, other, f.actor, use)
	_, err = app.Exec(ctx, `WITH c AS (INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,
 proposed_name,endpoint_update_variant,device_identity_custody,status,key_possession_verified_at,created_at,expires_at)
 SELECT gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),sha256('new'),sha256('locator'),material,sha256(material),'Another','test',
 'system-keychain-root-helper/v1','approved',now(),now()-interval '1 minute',now()+interval '1 hour'
 FROM (SELECT decode('04','hex')||sha256('a')||sha256('b') AS material) f RETURNING id)
 INSERT INTO device_enrollment_approvals(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint)
 SELECT gen_random_uuid(),id,$1,'approved',now(),sha256(uuid_send($2)),sha256('other') FROM c`, f.actor, key)
	requireReaderSetError(t, "withdrawal key reused for approval", err, "23505", "", "")
	if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT FROM managed_script_assignments WHERE script_id=$1 AND approved_revision IS NULL)
 AND EXISTS(SELECT FROM advisory_notification_events WHERE refresh_id=$2 AND new_critical_count IS NULL AND previously_open_critical_count IS NULL)`, f.script, f.refresh).Scan(&ok); err != nil || !ok {
		t.Fatalf("legacy evidence invented: %v", err)
	}
	mustExec(ctx, t, app, `UPDATE managed_script_assignments SET removed_at=now() WHERE script_id=$1`, f.script)
	const assign = `INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,assigned_by_user_id,assigned_at,approved_revision) VALUES(gen_random_uuid(),$1,$2,'once',$3,now(),$4)`
	_, err = app.Exec(ctx, assign, f.script, f.group, f.actor, 2)
	requireReaderSetError(t, "missing script revision", err, "23503", "", "")
	mustExec(ctx, t, app, assign, f.script, f.group, f.actor, 1)
	_, err = app.Exec(ctx, `UPDATE managed_script_assignments SET approved_revision=NULL`)
	requireReaderSetError(t, "rewrite approval", err, "42501", "", "")
	f.verifyAdvisories(t, h)
	verifyProfileFetch(t, h)
}

func (f deliveryEvidenceFixture) verifyAdvisories(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	next := uuid.New()
	mustExec(ctx, t, app, `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','available',now(),now(),now())`, next)
	const event = `INSERT INTO advisory_notification_events(id,refresh_id,event_type,new_critical_count,previously_open_critical_count) VALUES(gen_random_uuid(),$1,$2,$3,$4)`
	for _, args := range [][]any{{next, "vulnerability.critical-found", 1, nil}, {next, "vulnerability.critical-found", -1, 2}, {next, "vulnerability.remediation-overdue", 1, 2}} {
		_, err := app.Exec(ctx, event, args...)
		requireCheckViolation(t, err)
	}
	mustExec(ctx, t, app, event, next, "vulnerability.critical-found", 1, 2)
	const transition = `INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,resolution_reason,installed_versions,occurred_at,last_affected_refresh_id,verified_through_refresh_id)
 VALUES($1,$2,'formula','homebrew/core','curl','example',$3,$4,'["1"]',now(),$5,$6)`
	_, err := app.Exec(ctx, transition, f.refresh, f.device, "detected", nil, f.refresh, nil)
	requireCheckViolation(t, err)
	mustExec(ctx, t, app, transition, f.refresh, f.device, "detected", nil, f.refresh, f.refresh)
	_, err = app.Exec(ctx, transition, next, f.device, "resolved", "no_longer_reported", f.refresh, next)
	requireCheckViolation(t, err)
	const sweep = `SELECT sweep_advisory_finding_transitions(now()+interval '1 day',1)`
	var n int64
	if err := app.QueryRow(ctx, sweep).Scan(&n); err != nil || n != 0 {
		t.Fatalf("open detection swept: %d %v", n, err)
	}
	mustExec(ctx, t, app, transition, next, f.device, "resolved", "no_longer_reported", nil, nil)
	if err := app.QueryRow(ctx, sweep).Scan(&n); err != nil || n != 1 {
		t.Fatalf("closed detection retained: %d %v", n, err)
	}
	var ok bool
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM advisory_finding_transitions WHERE last_affected_refresh_id=$1) AND EXISTS(SELECT FROM advisory_finding_transitions WHERE refresh_id=$2 AND transition_kind='resolved')`, f.refresh, next).Scan(&ok); err != nil || !ok {
		t.Fatalf("checkpoint outlived its detection: %v", err)
	}
}

func verifyProfileFetch(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, asset, app := t.Context(), h.AssetPool(), h.ApplicationPool()
	enrol, profile, decl, rev, assignment, action, generation := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO mdm_devices(device_channel_id,authentication_generation,platform,model_family,operating_system,os_version) VALUES('fixture',$7,'macos','Mac','macOS','15.0');
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'fixture','fixture','device',true,'topic','magic','aa',1);
 INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES(sha256('certificate'),'certificate',now()+interval '1 hour','fixture');
 INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('fixture',sha256('certificate'));
 INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test');
 INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($2,'com.example.profile',gen_random_uuid(),'profile',sha256('profile'),ARRAY['com.example.payload'],'raw_upload');
 INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($3,'configuration','com.apple.configuration.legacy','com.example.configuration','profile_route');
 INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($4,$3,jsonb_build_object('ProfileURL','https://example.test/mdm/v1/profiles/'||$2::text));
 UPDATE mdm_declarations SET current_revision_id=$4 WHERE id=$3;
 INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($5,$1,'com.example.profile',$2,true,'declarative','declarative_eligible',sha256('route'),1,'declarative_apply_pending',$3);
 INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$3,$1);
 INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state) SELECT $6,$5,1,'declarative_apply',$2,$3,server_token,'pending' FROM mdm_declaration_revisions WHERE id=$4`, pgx.QueryExecModeSimpleProtocol, enrol, profile, decl, rev, assignment, action, generation)
	const receipt = `SELECT mdm_record_profile_fetch($1,$2,'https://example.test',$3,sha256($4::bytea))`
	record := func(want bool, cert string, id uuid.UUID, body string) {
		t.Helper()
		var ok bool
		if err := asset.QueryRow(ctx, receipt, []byte(cert), profile, id, []byte(body)).Scan(&ok); err != nil || ok != want {
			t.Fatalf("record fetch = %v, want %v: %v", ok, want, err)
		}
	}
	record(false, "other", action, "profile")
	record(false, "certificate", uuid.New(), "profile")
	record(false, "certificate", action, "different")
	_, err := app.Exec(ctx, receipt, []byte("certificate"), profile, action, []byte("profile"))
	requireReaderSetError(t, "app receipt writer", err, "42501", "", "")
	_, err = asset.Exec(ctx, `DELETE FROM mdm_profile_fetch_receipts`)
	requireReaderSetError(t, "asset receipt deletion", err, "42501", "", "")
	// Hold one fetch snapshot across a second fetch's first receipt. Restart
	// the entire losing transaction once, including its lookup, not just INSERT.
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead}
	fetch := func(tx pgx.Tx, overlap func() error) error {
		var body []byte
		if err := tx.QueryRow(ctx, `SELECT p.raw_profile FROM mdm_profile_route_actions x JOIN mdm_profiles p ON p.id=x.profile_id WHERE x.id=$1 AND p.id=$2`, action, profile).Scan(&body); err != nil {
			return err
		}
		if overlap != nil {
			if err := overlap(); err != nil {
				return err
			}
		}
		var recorded bool
		if err := tx.QueryRow(ctx, receipt, []byte("certificate"), profile, action, body).Scan(&recorded); err != nil {
			return err
		}
		if !recorded {
			return errors.New("valid profile fetch refused")
		}
		return nil
	}
	oneFetch := func() error {
		return pgx.BeginTxFunc(ctx, asset, opts, func(tx pgx.Tx) error { return fetch(tx, nil) })
	}
	err = pgx.BeginTxFunc(ctx, asset, opts, func(tx pgx.Tx) error { return fetch(tx, oneFetch) })
	requireReaderSetError(t, "overlapping first receipts", err, "40001", "", "")
	if err := oneFetch(); err != nil {
		t.Fatalf("fresh fetch transaction after serialization failure: %v", err)
	}
	record(true, "certificate", action, "profile")
	mustExec(ctx, t, app, `UPDATE mdm_profile_assignments SET generation=2 WHERE id=$1`, assignment)
	record(false, "certificate", action, "profile")
	var ok bool
	if err := app.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(enrolment_id=$1 AND profile_id=$2 AND authentication_generation=$3 AND raw_sha256=sha256('profile') AND declaration_revision_id=$4) FROM mdm_profile_fetch_receipts`, enrol, profile, generation, rev).Scan(&ok); err != nil || !ok {
		t.Fatalf("wrong fetch evidence: %v", err)
	}
}

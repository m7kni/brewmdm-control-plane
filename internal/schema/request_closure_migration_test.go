package schema_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestScriptRequestClosureMigration(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "309")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)

	seed := func(sql string, args ...any) {
		t.Helper()
		if err := alone(t, h, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	old, next, event := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{old, next} {
		seed(`INSERT INTO preauthorized_enrollment_authorizations(id,mint_batch_id,instance_id,lookup_key_version,
			lookup_mac,minted_by_user_id,minted_by_session_id,endpoint_update_variant,target_group_id,created_at,expires_at)
			VALUES($1,gen_random_uuid(),gen_random_uuid(),1,sha256(uuid_send($1)),gen_random_uuid(),gen_random_uuid(),'test',gen_random_uuid(),now(),now()+interval '1 hour')`, id)
	}
	seed(`INSERT INTO preauthorized_enrollment_response_signing_keys
		(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		VALUES(1,gen_random_uuid(),repeat('x',65)::bytea,sha256('key'),1,repeat('x',12)::bytea,'sealed',repeat('x',16)::bytea,'retained',now())`)
	seed(`INSERT INTO preauthorized_enrollment_prepare_outcomes
		(authorization_id,instance_id,key_fingerprint,public_key,prepare_attempt_nonce,key_material_version,request_equality_mac,
		first_request_equality_mac,endpoint_update_variant,proposed_name,prepare_outcome,disposition,response_signing_epoch,created_at,updated_at)
		VALUES($1,gen_random_uuid(),sha256('device'),repeat('x',65)::bytea,sha256('nonce'),1,sha256('request'),sha256('request'),
		'test','Fixture','binding-committed','terminal-consumed',1,now(),now())`, old)
	seed(`INSERT INTO preauthorized_enrollment_repair_links(id,old_authorization_id,successor_authorization_id,key_fingerprint,owner_user_id,created_at)
		VALUES(gen_random_uuid(),$1,$2,sha256('device'),gen_random_uuid(),now())`, old, next)
	seed(`INSERT INTO preauthorized_enrollment_prepare_audit_events(id,authorization_id,event_type,occurred_at)
		VALUES($1,$2,'binding-committed',now())`, event, old)
	user, script, use, token, request, person := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seed(scriptRequestRow, request, script, "run-now", user)
	seed(scriptRequestRow, person, script, "run-now", uuid.New())
	seed(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
		VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/example',now())`, use, user, token)
	seed(`INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data)
		SELECT gen_random_uuid(),'managed-script.run-requested',requested_by_user_id,script_id,requested_at,
		jsonb_build_object('schemaVersion',1,'scriptId',script_id,'revision',1,'deviceCount',1,'agentCredentialId',$2::uuid,'agentUseId',$3::uuid)
		FROM managed_script_run_requests WHERE id=$1`, request, token, use)

	device := uuid.New()
	seed(`INSERT INTO device_homebrew_inventory_current_packages
		(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		VALUES ($1,'formula','','example',gen_random_uuid(),now(),'{}'),
			($1,'formula','org/tap','example',gen_random_uuid(),now(),'{}')`, device)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	t.Logf("fresh and upgraded catalogues agree at %s", target.HexDigest())
	app := h.ApplicationPool()
	check := func(query string, args ...any) {
		t.Helper()
		var ok bool
		if err := app.QueryRow(ctx, query, args...).Scan(&ok); err != nil || !ok {
			t.Fatalf("%s: %v, %v", query, ok, err)
		}
	}
	// Previous servers still query and close these links until their
	// replacements have rolled out.
	check(`SELECT key_fingerprint=sha256('device') FROM preauthorized_enrollment_repair_links WHERE successor_authorization_id=$1`, next)
	check(`SELECT count(*)=2 FROM pg_index WHERE indisready AND indisvalid AND indexrelid IN
		('managed_endpoints_created_page_idx'::regclass,'inventory_package_identity_device_idx'::regclass)`)
	check(`SELECT array_agg(CASE WHEN tap_key='' THEN token ELSE tap_key || '/' || token END ORDER BY tap_key)
		=ARRAY['example','org/tap/example'] FROM device_homebrew_inventory_current_packages WHERE device_id=$1`, device)
	check(`SELECT repair_of=$1 AND repair_key_fingerprint=sha256('device') FROM preauthorized_enrollment_authorizations WHERE id=$2`, old, next)
	check(`SELECT event_type='binding-committed' AND authorization_id=$1 FROM preauthorized_enrollment_prepare_audit_events WHERE id=$2`, old, event)
	check(`SELECT agent_use_id=$1 AND completed_at IS NULL AND closed_reason IS NULL FROM managed_script_run_requests WHERE id=$2`, use, request)
	check(`SELECT agent_use_id IS NULL AND completed_at IS NULL AND closed_reason IS NULL FROM managed_script_run_requests WHERE id=$1`, person)
	mustExec(ctx, t, app, `UPDATE managed_script_run_requests SET completed_at=now(),closed_reason='requester-ended' WHERE id=$1`, request)
	check(`SELECT closed_reason='requester-ended' FROM managed_script_run_requests WHERE id=$1`, request)
	if _, err := app.Exec(ctx, `UPDATE managed_script_run_requests SET closed_reason='unknown' WHERE id=$1`, request); err == nil {
		t.Fatal("accepted an unknown reason")
	}
	const insertSCIM = `INSERT INTO scim_provisioning_audit_events(id,actor_kind,actor_id,operation,subject_id,outcome,details_digest,occurred_at)
		VALUES(gen_random_uuid(),'api-token',$1,$2,'fixture-group','changed',sha256('mapping'),now())`
	mustExec(ctx, t, app, insertSCIM, token, "mapping.set")
	check(`SELECT actor_kind='api-token' AND actor_id=$1 FROM scim_provisioning_audit_events WHERE subject_id='fixture-group'`, token)
	if _, err := app.Exec(ctx, insertSCIM, token, "credential.rotate"); err == nil {
		t.Fatal("an agent credential cannot rotate the SCIM bearer")
	}
	const proposal = `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data)
		VALUES(gen_random_uuid(),'fleet-config.group.proposal',$1,$2,now(),
			jsonb_build_object('schemaVersion',1,'proposalId',$3::uuid,'target','preprod','baseCommit',repeat('a',40)) || $4::jsonb)`
	group, id := uuid.New(), uuid.New()
	for _, data := range []string{`{}`, `{"pullRequest":42}`} {
		mustExec(ctx, t, app, proposal, user, group, id, data)
	}
	// The timeline and export both restrict their results to the Go vocabulary.
	check(`SELECT count(*)=2 AND count(data->'pullRequest')=1 FROM audit_events
		WHERE event_type='fleet-config.group.proposal' AND data->>'proposalId'=$1
		AND event_type=ANY($2::text[])`, id.String(), audit.KnownFoundationEventNames())
	for _, invalid := range []string{`{"pullRequest":0}`, `{"pullRequest":"42"}`, `{"target":"unknown"}`, `{"extra":true}`} {
		if _, err := app.Exec(ctx, proposal, user, group, id, invalid); err == nil {
			t.Fatalf("accepted invalid group proposal %s", invalid)
		}
	}
}

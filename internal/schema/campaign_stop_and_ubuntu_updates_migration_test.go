package schema_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestCampaignStopAndUbuntuUpdatesMigration330(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "330")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)

	actor := uuid.New()
	seedMigrationOwner(t, h, actor)
	seed := func(statement string, args ...any) {
		t.Helper()
		if err := alone(t, h, statement, args...); err != nil {
			t.Fatal(err)
		}
	}

	// Seed an active campaign with one running target and one queued target
	// on the predecessor schema so upgrade preservation and the new stopping
	// reconciliation path are both proved on migrated state.
	campaign, operation := uuid.New(), uuid.New()
	runningDevice, queuedDevice, ubuntuDevice := uuid.New(), uuid.New(), uuid.New()
	for _, item := range []struct {
		id       uuid.UUID
		platform string
		prefix   string
	}{
		{runningDevice, "macos", "/opt/homebrew"},
		{queuedDevice, "macos", "/opt/homebrew"},
		{ubuntuDevice, "linux", "/home/linuxbrew/.linuxbrew"},
	} {
		seed(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			VALUES($1,$1::uuid::text,'test','active',$2,now(),$3,$4)`, item.id, actor, item.platform, item.prefix)
	}
	tokenID, tokenUseID := uuid.New(), uuid.New()
	seed(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
		VALUES($1,'fixture',sha256('fixture-ubuntu-token'),$2,now(),now()+interval '1 day')`, tokenID, actor)
	seed(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
		VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/example',now())`, tokenUseID, actor, tokenID)

	seed(`INSERT INTO operation_campaigns(id,creator_user_id,command_kind,package_kind,package_identity,cask_upgrade_policy,target_snapshot_digest,target_snapshot_json,
			state,current_stage,stage_count,automatic_halt_failure_ratio_basis_points,staged_ratio_basis_points_denominator,created_at,updated_at)
		VALUES($1,$2,'homebrew-upgrade','cask','example-cask','skip-self-updating',sha256('snap'),'\x00','active',1,2,1000,10000,now(),now())`, campaign, actor)
	seed(`INSERT INTO operation_campaign_stages(campaign_id,stage_number,cumulative_basis_points,start_target_ordinal,end_target_ordinal,promoted_at,open_targets)
		VALUES($1,1,5000,0,2,now(),2),($1,2,10000,2,4,NULL,0)`, campaign)
	seed(`INSERT INTO operation_campaign_children(campaign_id,stage_number,batch_number,operation_id,created_at) VALUES($1,1,1,$2,now())`, campaign, operation)
	seed(`INSERT INTO operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,
			policy_envelope_digest,state,next_eligible_at,created_at,current_delivery_attempt_id)
		VALUES($1,$2,gen_random_uuid(),'\x01',1,1,'\x01','running',now(),now(),gen_random_uuid()),
		      ($1,$3,gen_random_uuid(),'\x01',1,1,'\x01','queued',now(),now(),NULL)`, operation, runningDevice, queuedDevice)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}

	app := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		mustExec(ctx, t, app, query, args...)
	}
	refuse := func(code, query string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, query, args...)
		wantCode(t, query, err, code)
	}

	// Part A: stopping state, stop-remaining receipt, reconciliation past the
	// failure-ratio threshold, and campaign remaining-stopped audit event.
	exec(`UPDATE operation_campaigns SET state='stopping',updated_at=now() WHERE id=$1`, campaign)
	exec(`INSERT INTO operation_campaign_mutation_receipts(idempotency_digest,request_fingerprint,action,campaign_id,resulting_state,resulting_stage,created_at)
		VALUES(sha256('stop-remaining-1'),sha256('fp-1'),'stop-remaining',$1,'stopping',1,now())`, campaign)

	// Cancelling the queued target while one target is still running keeps the
	// campaign in stopping with one open target remaining.
	exec(`UPDATE operation_targets SET state='cancelled',terminal_at=now(),terminal_disposition='cancelled' WHERE operation_id=$1 AND endpoint_id=$2`,
		operation, queuedDevice)
	requireAccessResult(t, app, `SELECT c.state='stopping' AND s.open_targets=1
		FROM operation_campaigns c JOIN operation_campaign_stages s ON s.campaign_id=c.id AND s.stage_number=1
		WHERE c.id=$1`, campaign)

	// When the last running target finishes as failed (100% failure ratio),
	// stopping transitions to cancelled rather than halted.
	exec(`UPDATE operation_targets SET state='failed',terminal_at=now(),terminal_disposition='failed' WHERE operation_id=$1 AND endpoint_id=$2`,
		operation, runningDevice)
	requireAccessResult(t, app, `SELECT c.state='cancelled' AND s.open_targets=0 AND s.failed_targets=1
		FROM operation_campaigns c JOIN operation_campaign_stages s ON s.campaign_id=c.id AND s.stage_number=1
		WHERE c.id=$1`, campaign)

	exec(`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
		VALUES('operation.campaign.remaining-stopped',$1,$2,now(),'{}'::jsonb)`, actor, campaign)
	refuse("23514", `INSERT INTO audit_events(event_type,subject_id,occurred_at,data)
		VALUES('operation.campaign.remaining-stopped',$1,now(),'{}'::jsonb)`, campaign)
	refuse("23514", `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
		VALUES('operation.campaign.remaining-stopped',$1,$2,now(),'{"extra":1}'::jsonb)`, actor, campaign)

	// Part B: Ubuntu security update device status table, constraints and grants.
	obsID := uuid.New()
	refuse("23514", `INSERT INTO ubuntu_security_update_devices(device_id,runner_version,switch_state,trust_state,assessment_state,status_at)
		VALUES($1,'1.0.0','enabled','ready','unavailable',now())`, ubuntuDevice)
	refuse("23514", `INSERT INTO ubuntu_security_update_devices(device_id,runner_version,switch_state,trust_state,key_epoch,assessment_state,status_at)
		VALUES($1,'1.0.0','enabled','key-missing',1,'unavailable',now())`, ubuntuDevice)
	refuse("23514", `INSERT INTO ubuntu_security_update_devices(device_id,runner_version,switch_state,trust_state,assessment_state,observation_id,status_at)
		VALUES($1,'1.0.0','enabled','key-missing','stale',$2,now())`, ubuntuDevice, obsID)
	exec(`INSERT INTO ubuntu_security_update_devices(device_id,runner_version,switch_state,trust_state,key_epoch,key_fingerprint,reboot_required,
			assessment_state,observation_id,observed_at,index_date,index_expires_at,assessment,status_at)
		VALUES($1,'1.0.0','enabled','ready',1,'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',false,
			'complete',$2,now(),now(),now()+interval '24 hours','{"updates":[]}'::jsonb,now())`, ubuntuDevice, obsID)
	exec(`UPDATE ubuntu_security_update_devices SET last_polled_at=now(),last_refusal='package-lock-busy' WHERE device_id=$1`, ubuntuDevice)
	refuse("42501", `DELETE FROM ubuntu_security_update_devices WHERE device_id=$1`, ubuntuDevice)

	// Part B: Ubuntu security update requests, partial active uniqueness,
	// signing/result invariants, and column-scoped UPDATE grants.
	run1, run2, run3 := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO ubuntu_security_update_requests(run_id,device_id,observation_id,index_expires_at,requested_by_user_id,agent_token_id,agent_use_id,
			idempotency_key_digest,request_fingerprint,packages,state,created_at,expires_at)
		VALUES($1,$2,$3,now()+interval '24 hours',$4,$5,$6,sha256('idem-1'),sha256('req-1'),'[{"name":"jq"}]'::jsonb,'waiting-for-host',now(),now()+interval '12 hours')`,
		run1, ubuntuDevice, obsID, actor, tokenID, tokenUseID)
	// Second active request for the same device violates ubuntu_security_update_requests_active_idx.
	refuse("23505", `INSERT INTO ubuntu_security_update_requests(run_id,device_id,observation_id,index_expires_at,requested_by_user_id,
			idempotency_key_digest,request_fingerprint,packages,state,created_at,expires_at)
		VALUES($1,$2,$3,now()+interval '24 hours',$4,sha256('idem-2'),sha256('req-2'),'[{"name":"jq"}]'::jsonb,'waiting-for-host',now(),now()+interval '12 hours')`,
		run2, ubuntuDevice, obsID, actor)
	// Immutable columns refuse UPDATE from brewmdm_app, and DELETE is refused.
	refuse("42501", `UPDATE ubuntu_security_update_requests SET packages='[]'::jsonb WHERE run_id=$1`, run1)
	refuse("42501", `UPDATE ubuntu_security_update_requests SET requested_by_user_id=$2 WHERE run_id=$1`, run1, actor)
	refuse("42501", `UPDATE ubuntu_security_update_requests SET expires_at=now()+interval '48 hours' WHERE run_id=$1`, run1)
	refuse("42501", `DELETE FROM ubuntu_security_update_requests WHERE run_id=$1`, run1)

	// Delivered requires signing material and delivered_at.
	refuse("23514", `UPDATE ubuntu_security_update_requests SET state='delivered' WHERE run_id=$1`, run1)
	exec(`UPDATE ubuntu_security_update_requests SET state='delivered',signing_key_epoch=1,device_key_sha256=sha256('devkey'),
			issued_at=now(),delivered_at=now(),payload='\x7b7d'::bytea,payload_digest=sha256('payload'),signature='sig' WHERE run_id=$1`, run1)
	// Refused requires refusal_reason; succeeded requires refusal_reason IS NULL.
	refuse("23514", `UPDATE ubuntu_security_update_requests SET state='refused' WHERE run_id=$1`, run1)
	exec(`UPDATE ubuntu_security_update_requests SET state='refused',refusal_reason='plan-changed',finished_at=now(),
			reboot_required_before=false,reboot_required_after=false,package_outcomes='[]'::jsonb,result_digest=sha256('res'),result_received_at=now() WHERE run_id=$1`, run1)

	// Duplicate idempotency digest for the same device is still refused after completion.
	refuse("23505", `INSERT INTO ubuntu_security_update_requests(run_id,device_id,observation_id,index_expires_at,requested_by_user_id,
			idempotency_key_digest,request_fingerprint,packages,state,created_at,expires_at)
		VALUES($1,$2,$3,now()+interval '24 hours',$4,sha256('idem-1'),sha256('req-1'),'[{"name":"jq"}]'::jsonb,'waiting-for-host',now(),now()+interval '12 hours')`,
		run2, ubuntuDevice, obsID, actor)
	// A new active request with a fresh idempotency digest succeeds once prior work is terminal.
	exec(`INSERT INTO ubuntu_security_update_requests(run_id,device_id,observation_id,index_expires_at,requested_by_user_id,
			idempotency_key_digest,request_fingerprint,packages,state,created_at,expires_at)
		VALUES($1,$2,$3,now()+interval '24 hours',$4,sha256('idem-3'),sha256('req-3'),'[{"name":"jq"}]'::jsonb,'waiting-for-host',now(),now()+interval '12 hours')`,
		run2, ubuntuDevice, obsID, actor)
	refuse("23514", `UPDATE ubuntu_security_update_requests SET state='cancelled',closed_reason='requester-ended' WHERE run_id=$1`, run2)
	exec(`UPDATE ubuntu_security_update_requests SET state='closed',closed_reason='requester-ended' WHERE run_id=$1`, run2)
	// Mismatched agent_token_id / agent_use_id is refused.
	refuse("23514", `INSERT INTO ubuntu_security_update_requests(run_id,device_id,observation_id,index_expires_at,requested_by_user_id,agent_token_id,
			idempotency_key_digest,request_fingerprint,packages,state,created_at,expires_at)
		VALUES($1,$2,$3,now()+interval '24 hours',$4,$5,sha256('idem-4'),sha256('req-4'),'[{"name":"jq"}]'::jsonb,'waiting-for-host',now(),now()+interval '12 hours')`,
		run3, ubuntuDevice, obsID, actor, tokenID)

	// Part B: all 6 Ubuntu security update audit events accept valid rows and refuse malformed ones.
	for _, valid := range []struct {
		event string
		actor *uuid.UUID
		data  string
	}{
		{"ubuntu.security-update.requested", &actor, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"observationId":%q,"packageCount":2}`, ubuntuDevice, obsID)},
		{"ubuntu.security-update.requested", &actor, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"observationId":%q,"packageCount":1,"agentUseId":%q}`, ubuntuDevice, obsID, tokenUseID)},
		{"ubuntu.security-update.delivered", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"signingKeyEpoch":1}`, ubuntuDevice)},
		{"ubuntu.security-update.completed", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"outcome":"succeeded"}`, ubuntuDevice)},
		{"ubuntu.security-update.completed", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"outcome":"refused","refusalReason":"plan-changed"}`, ubuntuDevice)},
		{"ubuntu.security-update.cancelled", &actor, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q}`, ubuntuDevice)},
		{"ubuntu.security-update.closed", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"reason":"requester-ended"}`, ubuntuDevice)},
		{"ubuntu.security-update.expired", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"reason":"window-expired"}`, ubuntuDevice)},
	} {
		exec(`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,now(),$4::jsonb)`,
			valid.event, valid.actor, run1, valid.data)
	}
	for _, bad := range []struct {
		event string
		actor *uuid.UUID
		data  string
	}{
		{"ubuntu.security-update.requested", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"observationId":%q,"packageCount":1}`, ubuntuDevice, obsID)},
		{"ubuntu.security-update.delivered", &actor, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"signingKeyEpoch":1}`, ubuntuDevice)},
		{"ubuntu.security-update.completed", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"outcome":"refused"}`, ubuntuDevice)},
		{"ubuntu.security-update.completed", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"outcome":"succeeded","refusalReason":"plan-changed"}`, ubuntuDevice)},
		{"ubuntu.security-update.cancelled", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q}`, ubuntuDevice)},
		{"ubuntu.security-update.closed", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"reason":"other"}`, ubuntuDevice)},
		{"ubuntu.security-update.expired", nil, fmt.Sprintf(`{"schemaVersion":1,"deviceId":%q,"reason":"other"}`, ubuntuDevice)},
	} {
		refuse("23514", `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,now(),$4::jsonb)`,
			bad.event, bad.actor, run1, bad.data)
	}
}

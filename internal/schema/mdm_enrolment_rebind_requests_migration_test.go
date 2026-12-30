package schema_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMDMEnrolmentRebindRequests(t *testing.T) {
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "332")
	target := auditSchemaAfter(t, current, index)
	for _, mode := range []string{"fresh", "upgrade"} {
		t.Run(mode, func(t *testing.T) {
			h := startEmptyParallel(t)
			ctx, app := t.Context(), h.ApplicationPool()
			if mode == "upgrade" {
				fingerprinttest.Apply(ctx, t, h, before)
				mustExec(ctx, t, app, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data)
 VALUES('mdm.enrolment.rebind-refused',gen_random_uuid(),now(),jsonb_build_object('schemaVersion',1,
 'reason','foreign-lineage-held-channel','subjectKind','device-channel','certificateSha256',repeat('a',64)))`)
			}
			fingerprinttest.Apply(ctx, t, h, target)
			if mode == "upgrade" {
				if got := chainText(ctx, t, app, `SELECT data->>'subjectKind' FROM audit_events WHERE event_type='mdm.enrolment.rebind-refused'`); got != "device-channel" {
					t.Errorf("historical subject kind = %q", got)
				}
			}
			owner, enrolment, request := uuid.New(), uuid.New(), uuid.New()
			seedMigrationOwner(t, h, owner)
			checkRebindApproval(t, h, owner, enrolment, request)
			checkRebindEvents(t, h, owner, enrolment, request)
		})
	}
}

func checkRebindApproval(t *testing.T, h *testdb.Harness, owner, enrolment, request uuid.UUID) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	retirement := uuid.New()
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version)
 VALUES('fixture','macos','Mac','macOS','15.0');
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,checked_out) VALUES($1,'fixture','fixture','device',true);
 INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES(sha256('certificate'),'certificate',now()+interval '1 hour');
 INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,
 device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
 VALUES($2,sha256('receipt'),$3,sha256('request'),$1,'fixture',now(),1,1,1,0);
 INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES('fixture',$2,now())`, pgx.QueryExecModeSimpleProtocol, enrolment, retirement, owner)
	const insert = `INSERT INTO mdm_enrolment_rebind_requests(id,enrolment_id,device_channel_id,retirement_id,certificate_sha256,refused_at,expires_at)
 SELECT $1,$2,'fixture',$3,certificate_sha256,now(),expires_at FROM mdm_scep_identities WHERE certificate_sha256=sha256('certificate')`
	mustExec(ctx, t, app, insert, uuid.New(), enrolment, nil)
	_, err := app.Exec(ctx, insert, uuid.New(), enrolment, nil)
	wantCode(t, "duplicate legacy epoch", err, "23505")
	_, err = app.Exec(ctx, insert, request, enrolment, retirement)
	wantCode(t, "missing retirement membership", err, "23503")
	mustExec(ctx, t, app, `INSERT INTO mdm_retirement_enrolments(retirement_id,enrolment_id) VALUES($1,$2)`, retirement, enrolment)
	mustExec(ctx, t, app, insert, request, enrolment, retirement)
	_, err = app.Exec(ctx, `UPDATE mdm_enrolment_rebind_requests SET consumed_at=refused_at WHERE id=$1`, request)
	wantCode(t, "consumption before approval", err, "23514")
	_, err = app.Exec(ctx, `UPDATE mdm_enrolment_rebind_requests SET expires_at=now() WHERE id=$1`, request)
	wantCode(t, "immutable expiry", err, "42501")
	mustExec(ctx, t, app, `UPDATE mdm_enrolment_rebind_requests SET approved_by=$2,approved_at=refused_at WHERE id=$1`, request, owner)
	_, err = app.Exec(ctx, `UPDATE mdm_enrolment_rebind_requests SET consumed_at=expires_at WHERE id=$1`, request)
	wantCode(t, "exclusive expiry", err, "23514")
	mustExec(ctx, t, app, `UPDATE mdm_enrolment_rebind_requests SET consumed_at=approved_at WHERE id=$1`, request)
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES(sha256('challenge'),now()+interval '1 hour');
 INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES(sha256('challenge'),8191)`)
	mustExec(ctx, t, app, `INSERT INTO mdm_device_channel_reinstatements(retirement_id,device_channel_id,retired_at,reinstated_at,challenge_sha256,certificate_sha256)
 SELECT retirement_id,device_channel_id,retired_at,now(),sha256('challenge'),sha256('certificate') FROM mdm_retired_device_channels WHERE retirement_id=$1`, retirement)
	if got := chainText(ctx, t, app, `SELECT release_reinstated_mdm_retired_device_channel('fixture')::text`); got != "1" {
		t.Errorf("released %s tombstones, want one", got)
	}
	if got := chainText(ctx, t, app, `SELECT approved_by::text FROM mdm_enrolment_rebind_requests WHERE id=$1 AND retirement_id=$2 AND consumed_at IS NOT NULL`, request, retirement); got != owner.String() {
		t.Errorf("retained approver = %q, want %s", got, owner)
	}
}

func checkRebindEvents(t *testing.T, h *testdb.Harness, owner, enrolment, request uuid.UUID) {
	t.Helper()
	const insert = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES($1,$2,$3,now(),jsonb_build_object('schemaVersion',1,'requestId',$4::uuid) || $5::jsonb)`
	const refusal = `{"subjectKind":"enrolment","reason":"approval-required","certificateSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
	for _, tc := range []struct {
		event      string
		actor      any
		data, code string
	}{
		{"rebind-refused", nil, refusal, ""},
		{"rebind-approved", owner, `{}`, ""},
		{"rebind-consumed", nil, `{}`, ""},
		{"rebind-approved", nil, `{}`, "23514"},
		{"rebind-consumed", owner, `{}`, "23514"},
		{"rebind-approved", owner, `{"extra":1}`, "23514"},
		{"rebind-consumed", nil, `{"requestId":null}`, "23514"},
		{"rebind-consumed", nil, `{"schemaVersion":"1"}`, "23514"},
	} {
		_, err := h.ApplicationPool().Exec(t.Context(), insert, "mdm.enrolment."+tc.event, tc.actor, enrolment, request, tc.data)
		wantCode(t, tc.event+" "+tc.data, err, tc.code)
	}
}

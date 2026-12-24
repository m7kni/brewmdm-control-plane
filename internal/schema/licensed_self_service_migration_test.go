package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	licensedSelfServiceStep        = "303"
	licensedSelfServicePredecessor = "d149e4ba168474615094e91536dbb36e65b137080e31fc4a638ac709261e2c05"
)

// The upgrade (#4321) binds a request to its own asset and to one install made
// for it, records one confirmation, and closes the audit event's data.
func TestLicensedSelfServiceMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == licensedSelfServiceStep })
	if index < 1 || current.Steps[index].FromDigest != licensedSelfServicePredecessor {
		t.Fatalf("missing licensed self-service transition %s", licensedSelfServiceStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	material := seedEpisodeMaterial(t, h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	app := h.ApplicationPool()
	code := func(name, want, sql string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, sql, args...)
		got := ""
		var failure *pgconn.PgError
		if errors.As(err, &failure) {
			got = failure.Code
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != want {
			t.Fatalf("%s: code %q, want %q: %v", name, got, want, err)
		}
	}

	group, offer, request, install := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	var unit uuid.UUID
	if err := app.QueryRow(ctx, `SELECT id FROM mdm_apps_books_units`).Scan(&unit); err != nil {
		t.Fatal(err)
	}
	mustExec(ctx, t, app, `WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Offer',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,'Offer',sha256('members'),$2,now() FROM g`, group, material.actor)
	mustExec(ctx, t, app, `INSERT INTO device_group_enrolment_memberships(group_id,revision,enrolment_id) VALUES($1,1,$2)`, group, material.enrol)
	const (
		assign = `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,'123','STDQ',$3,$4,now(),$5)`
		ask    = `INSERT INTO mdm_licensed_self_service_requests(id,unit_id,adam_id,pricing_param,group_assignment_id,device_id,enrolment_id,authentication_generation,requester_local_uid,requester_audit_session_id,requested_at)
 VALUES($1,$2,$3,'STDQ',$4,$5,$6,$7,501,1,clock_timestamp())`
		add     = `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,install_mode) VALUES($1,$2,'123','STDQ',$3,'example',$4)`
		fulfil  = `INSERT INTO mdm_licensed_self_service_fulfilments(request_id,install_id) VALUES($1,$2)`
		confirm = `UPDATE mdm_licensed_self_service_fulfilments SET confirmed_at=now(),evidence_source='inventory',evidence_id=gen_random_uuid() WHERE request_id=$1`
		record  = `INSERT INTO audit_events(event_type,actor_device_id,subject_id,data,occurred_at) VALUES('mdm.licensed-self-service.requested',$1,$2,$3::jsonb,clock_timestamp())`
	)
	mustExec(ctx, t, app, assign, offer, unit, group, material.actor, "optional")
	code("another asset", "23514", ask, uuid.New(), unit, "456", offer, material.device, material.enrol, material.generation)
	code("request", "", ask, request, unit, "123", offer, material.device, material.enrol, material.generation)
	code("second open request", "23505", ask, uuid.New(), unit, "123", offer, material.device, material.enrol, material.generation)
	code("an install from before the request", "23514", fulfil, request, material.install)
	mustExec(ctx, t, app, `UPDATE mdm_apps_books_installs SET retired_at=now() WHERE id=$1`, material.install)
	code("install", "", add, install, unit, material.enrol, "Required")
	code("fulfilment", "", fulfil, request, install)
	code("second fulfilment", "23505", fulfil, request, install)
	code("confirmation", "", confirm, request)
	code("second confirmation", "23514", confirm, request)
	code("rewriting the requester", "42501", `UPDATE mdm_licensed_self_service_requests SET requester_local_uid=502 WHERE id=$1`, request)
	code("deleting the request", "42501", `DELETE FROM mdm_licensed_self_service_requests WHERE id=$1`, request)

	moved := uuid.New()
	mustExec(ctx, t, app, `UPDATE mdm_apps_books_group_assignments SET removed_at=now() WHERE id=$1`, offer)
	mustExec(ctx, t, app, assign, moved, unit, group, material.actor, "optional")
	code("following a replaced assignment", "", `UPDATE mdm_licensed_self_service_requests SET group_assignment_id=$2 WHERE id=$1`, request, moved)
	code("going back to a removed one", "23514", `UPDATE mdm_licensed_self_service_requests SET group_assignment_id=$2 WHERE id=$1`, request, offer)
	code("close", "", `UPDATE mdm_licensed_self_service_requests SET closed_at=clock_timestamp() WHERE id=$1`, request)
	code("reopen", "23514", `UPDATE mdm_licensed_self_service_requests SET closed_at=NULL WHERE id=$1`, request)

	data := func(uid string) string {
		return `{"schemaVersion":1,"unitId":"` + unit.String() + `","adamId":"123","pricingParam":"STDQ","assignmentId":"` + moved.String() + `","localUid":` + uid + `}`
	}
	code("audit event", "", record, material.device, request, data("501"))
	code("audit event with no user", "23514", record, material.device, request, data("0"))
	code("audit event with no device", "23514", record, nil, request, data("501"))
	code("audit event with other data", "23514", record, material.device, request, `{"schemaVersion":1}`)
}

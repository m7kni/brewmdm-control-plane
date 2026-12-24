package schema_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// A licensed request (#4321) may name an install older than itself only when that
// is the live, declared install of the same app on the same enrolment, in the
// request's authentication generation.
func TestLicensedRequestTakesOnlyItsOwnLiveDeclaration(t *testing.T) {
	ctx, h := t.Context(), startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, currentSchemaCached(t))
	material := seedEpisodeMaterial(t, h)
	app := h.ApplicationPool()
	var unit, declaration uuid.UUID
	if err := app.QueryRow(ctx, `SELECT unit_id,declaration_id FROM mdm_apps_books_installs WHERE id=$1`, material.install).Scan(&unit, &declaration); err != nil {
		t.Fatal(err)
	}
	group := uuid.New()
	mustExec(ctx, t, app, `WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Offer',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,'Offer',sha256('members'),$2,now() FROM g`, group, material.actor)
	mustExec(ctx, t, app, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, material.enrol)
	ask := func(adam string) uuid.UUID {
		t.Helper()
		offer, request := uuid.New(), uuid.New()
		mustExec(ctx, t, app, `UPDATE mdm_licensed_self_service_requests SET closed_at=clock_timestamp() WHERE closed_at IS NULL AND adam_id=$1`, adam)
		mustExec(ctx, t, app, `UPDATE mdm_apps_books_group_assignments SET removed_at=now() WHERE removed_at IS NULL AND adam_id=$1`, adam)
		mustExec(ctx, t, app, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,$3,'STDQ',$4,$5,now(),'optional')`,
			offer, unit, adam, group, material.actor)
		mustExec(ctx, t, app, `INSERT INTO mdm_licensed_self_service_requests(id,unit_id,adam_id,pricing_param,group_assignment_id,device_id,enrolment_id,authentication_generation,requester_local_uid,requester_audit_session_id,requested_at)
 VALUES($1,$2,$3,'STDQ',$4,$5,$6,$7,501,1,clock_timestamp())`, request, unit, adam, offer, material.device, material.enrol, material.generation)
		return request
	}
	const fulfil = `INSERT INTO mdm_licensed_self_service_fulfilments(request_id,install_id) VALUES($1,$2)`
	// Each refused case differs from the accepted one in the setup alone.
	refused := func(name string, request uuid.UUID, setup string, args ...any) {
		t.Helper()
		tx, err := h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if setup != "" {
			if tag, err := tx.Exec(ctx, setup, args...); err != nil || tag.RowsAffected() == 0 {
				t.Fatalf("%s: setup changed %d rows: %v", name, tag.RowsAffected(), err)
			}
		}
		_, err = tx.Exec(ctx, fulfil, request, material.install)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "23514" {
			t.Fatalf("%s: %v, want a refusal", name, err)
		}
	}
	first := ask("123")
	refused("an install that went by command", first, `UPDATE mdm_apps_books_installs SET declaration_id=NULL,declared_at=NULL WHERE id=$1`, material.install)
	refused("a retired install", first, `UPDATE mdm_apps_books_installs SET retired_at=now() WHERE id=$1`, material.install)
	refused("an Optional install", first, `UPDATE mdm_apps_books_installs SET install_mode='Optional' WHERE id=$1`, material.install)
	refused("a withdrawn declaration", first, `DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration)
	refused("a Mac that enrolled again", first, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='fixture'`)
	refused("another app", ask("456"), "")
	refused("another enrolment", first, `WITH d AS (INSERT INTO mdm_devices SELECT (jsonb_populate_record(d,'{"device_channel_id":"other","serial_number":"other"}')).* FROM mdm_devices d WHERE device_channel_id='fixture'),
 e AS (INSERT INTO mdm_enrolments SELECT (jsonb_populate_record(e,jsonb_build_object('id',$1::uuid,'normalised_id','other','device_channel_id','other'))).* FROM mdm_enrolments e WHERE id=$2)
 UPDATE mdm_apps_books_installs SET enrolment_id=$1 WHERE id=$3`, uuid.New(), material.enrol, material.install)
	mustExec(ctx, t, app, fulfil, first, material.install)

	second := ask("123") // Closes the first request.
	mustExec(ctx, t, app, fulfil, second, material.install)

	// The new right covers the one column.
	mustExec(ctx, t, app, `UPDATE mdm_apps_books_installs SET install_mode='Required' WHERE id=$1`, material.install)
	if _, err := app.Exec(ctx, `UPDATE mdm_apps_books_installs SET serial_number='other' WHERE id=$1`, material.install); sqlState(t, err) != "42501" {
		t.Fatalf("the app role changed another column: %v", err)
	}
}

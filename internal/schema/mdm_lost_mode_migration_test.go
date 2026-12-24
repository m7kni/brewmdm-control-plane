package schema_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// The proof enters the production runner at the exact predecessor digest of
// the Lost Mode step (located by its DDL, so a renumbering at integration keeps
// it honest), walks that immutable step forward, and checks the ledger,
// fresh/migrated catalogue equality, retained custody and queue alarms, the
// retention bound, the new alarm kind and the value-free audit guards.
func TestLostModeMigrationComposition(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if strings.Contains(string(step.SQL), "CREATE TABLE mdm_device_locations") {
			if index >= 0 {
				t.Fatal("more than one step creates mdm_device_locations")
			}
			index = i
		}
	}
	if index < 1 {
		t.Fatal("the Lost Mode step requires an immutable predecessor")
	}
	step := current.Steps[index]
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != step.FromDigest || current.Steps[index-1].ToDigest != step.FromDigest {
		t.Fatalf("step %s predecessor differs from its exact snapshot", step.ID)
	}
	if target.HexDigest() != step.ToDigest {
		t.Fatalf("step %s target mismatch", step.ID)
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture := fpSeedCustodyAndBindings(ctx, t, h)
	owner := h.MigrationPool()
	command, queue := uuid.New(), uuid.New()
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,parked_at,park_reason) VALUES($1,$2,$3,1,'parked',clock_timestamp(),'expired')`, queue, fixture.DeviceEnrolmentID, command); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_command_queue_alarms(queue_id,alarm_kind) VALUES($1,'expired')`, queue); err != nil {
		t.Fatal(err)
	}
	alarms := func() string {
		t.Helper()
		var raw string
		if err := owner.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(a) ORDER BY id)::text FROM mdm_command_queue_alarms a`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := alarms()
	fpApply(ctx, t, h, target)
	fpAssertCustodyAndBindings(ctx, t, h, fixture)
	if before != alarms() {
		t.Fatalf("migration %s altered a retained queue alarm", step.ID)
	}
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("migration %s catalogue differs from its fresh target", step.ID)
	}
	var ledger int
	if err = owner.QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id=$1 AND from_digest=$2 AND to_digest=$3`, step.ID, prior.HexDigest(), target.HexDigest()).Scan(&ledger); err != nil || ledger != 1 {
		t.Fatalf("exact %s ledger=%d err=%v", step.ID, ledger, err)
	}
	refused := func(name string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("%s: want check violation, got %v", name, err)
		}
	}
	app := h.ApplicationPool()
	location := func(expiry string, latitude float64) error {
		_, err := app.Exec(ctx, `INSERT INTO mdm_device_locations(enrolment_id,command_id,latitude,longitude,received_at,expires_at) VALUES($1,$2,$3,0,statement_timestamp(),statement_timestamp()+$4::interval)`, fixture.DeviceEnrolmentID, command, latitude, expiry)
		return err
	}
	refused("retention beyond seven days", location("604801 seconds", 1))
	refused("retention below one hour", location("3599 seconds", 1))
	refused("latitude out of range", location("1 hour", 91))
	if err = location("604800 seconds", 1); err != nil {
		t.Fatalf("seven-day fix refused: %v", err)
	}
	if _, err = app.Exec(ctx, `INSERT INTO mdm_command_queue_alarms(queue_id,alarm_kind) VALUES($1,'lost-mode')`, queue); err != nil {
		t.Fatalf("lost-mode alarm refused: %v", err)
	}
	user := uuid.New()
	if _, err = owner.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user); err != nil {
		t.Fatal(err)
	}
	audit := func(event, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, event, user, fixture.DeviceEnrolmentID, data)
		return err
	}
	commandUUID := uuid.NewString()
	refused("lost-mode message in audit", audit("mdm.lost-mode.requested", `{"schemaVersion":1,"commandUuid":"`+commandUUID+`","command":"EnableLostMode","message":"value"}`))
	refused("location coordinates in audit", audit("mdm.location.read", `{"schemaVersion":1,"present":true,"latitude":1}`))
	refused("foreign lost-mode command", audit("mdm.lost-mode.requested", `{"schemaVersion":1,"commandUuid":"`+commandUUID+`","command":"EraseDevice"}`))
	if err = audit("mdm.lost-mode.requested", `{"schemaVersion":1,"commandUuid":"`+commandUUID+`","command":"EnableLostMode"}`); err != nil {
		t.Fatalf("value-free lost-mode audit refused: %v", err)
	}
	if err = audit("mdm.location.read", `{"schemaVersion":1,"present":false}`); err != nil {
		t.Fatalf("value-free location audit refused: %v", err)
	}
	t.Logf("exact %s ledger=%d; custody and alarms retained; fresh/migrated catalogue equal", step.ID, ledger)
}

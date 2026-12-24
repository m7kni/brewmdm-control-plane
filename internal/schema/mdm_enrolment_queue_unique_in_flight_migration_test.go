package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestMDMEnrolmentQueueUniqueInFlightMigrationCleansDuplicatesAndEnforcesIndex(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	const migrationID = "233"
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return step.ID == migrationID
	})
	if index < 0 {
		t.Fatalf("migration %s is missing", migrationID)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)

	migration, app := h.MigrationPool(), h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := migration.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	enrolA, enrolB := uuid.New(), uuid.New()
	for _, item := range []struct {
		id     uuid.UUID
		device string
	}{
		{enrolA, "queue-unique-mig-a"},
		{enrolB, "queue-unique-mig-b"},
	} {
		exec(`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, item.device)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, item.id, item.device)
	}

	now := time.Now().UTC()
	insertCmd := func(expires time.Time) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',$3,$4)`, id, uuid.NewString(), []byte("cmd"), expires)
		return id
	}

	expiredCmd := insertCmd(now.Add(-time.Hour))
	olderLiveCmd := insertCmd(now.Add(time.Hour))
	newerLiveCmd := insertCmd(now.Add(time.Hour))
	otherEnrolCmd := insertCmd(now.Add(time.Hour))
	extraCmd := insertCmd(now.Add(time.Hour))

	expiredQueueID := uuid.New()
	olderLiveQueueID := uuid.New()
	newerLiveQueueID := uuid.New()
	otherEnrolQueueID := uuid.New()

	// Predecessor allows multiple in_flight rows on the same enrolment.
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) VALUES($1,$2,$3,1,'in_flight',$4,1)`, expiredQueueID, enrolA, expiredCmd, now.Add(-2*time.Hour))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) VALUES($1,$2,$3,2,'in_flight',$4,1)`, olderLiveQueueID, enrolA, olderLiveCmd, now.Add(-20*time.Minute))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) VALUES($1,$2,$3,3,'in_flight',$4,1)`, newerLiveQueueID, enrolA, newerLiveCmd, now.Add(-5*time.Minute))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) VALUES($1,$2,$3,1,'in_flight',$4,1)`, otherEnrolQueueID, enrolB, otherEnrolCmd, now.Add(-10*time.Minute))

	fingerprinttest.Apply(ctx, t, h, target)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from fresh schema")
	}

	stateOf := func(id uuid.UUID) (state, parkReason string) {
		t.Helper()
		if err := app.QueryRow(ctx, `SELECT state, COALESCE(park_reason,'') FROM mdm_enrolment_queue WHERE id=$1`, id).Scan(&state, &parkReason); err != nil {
			t.Fatal(err)
		}
		return state, parkReason
	}
	if s, r := stateOf(expiredQueueID); s != "parked" || r != "expired" {
		t.Fatalf("expired duplicate in_flight = (%q,%q), want (parked,expired)", s, r)
	}
	var alarmCount int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM mdm_command_queue_alarms WHERE queue_id=$1 AND alarm_kind='expired'`, expiredQueueID).Scan(&alarmCount); err != nil || alarmCount != 1 {
		t.Fatalf("expired alarm count=%d err=%v, want 1", alarmCount, err)
	}
	if s, _ := stateOf(olderLiveQueueID); s != "queued" {
		t.Fatalf("older live duplicate in_flight = %q, want queued", s)
	}
	if s, _ := stateOf(newerLiveQueueID); s != "in_flight" {
		t.Fatalf("newest live in_flight = %q, want in_flight", s)
	}
	if s, _ := stateOf(otherEnrolQueueID); s != "in_flight" {
		t.Fatalf("distinct enrolment in_flight = %q, want in_flight", s)
	}

	var pgErr *pgconn.PgError
	_, err = app.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) VALUES($1,$2,$3,4,'in_flight',clock_timestamp(),1)`, uuid.New(), enrolA, extraCmd)
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("post-migration duplicate in_flight insert err = %v, want SQLSTATE 23505", err)
	}
}

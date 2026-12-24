package deviceread

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The device record shows how a managed migration ended, for the enrolment it
// moved and no later one.
func TestAnEnrolmentShowsHowItsManagedMigrationEnded(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := context.Background()
	admin := resolutionSession(t, h, "admin")
	seed := func(query string, args ...any) {
		t.Helper()
		tx, err := h.AdminPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// The migration's bridge is outside this read's contract.
		if _, err = tx.Exec(ctx, "SET LOCAL session_replication_role = replica"); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	const channel = "migrated-channel"
	enrolment, generation := uuid.New(), uuid.New()
	moved := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	released := moved.Add(20 * time.Minute)
	seed("INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version,authentication_generation) VALUES ($1,'SERIAL','Mac1','macOS','26.0',$2)", channel, generation)
	seed("INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES ($1,$2,$2,'device','topic','magic','00',true,1)", enrolment, channel)
	service, err := NewServiceWithUserEnrolment(h.MigrationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	read := func() *EnrolmentManagedMigration {
		t.Helper()
		detail, err := service.Enrolment(ctx, admin, enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		return detail.ManagedMigration
	}
	if got := read(); got != nil {
		t.Fatalf("an ordinary enrolment reports a migration: %+v", got)
	}
	seed("INSERT INTO mdm_ade_managed_migrations(challenge_sha256,authentication_generation,apple_deadline,enrolment_id,activated_at) VALUES (sha256('migration'),$1,$2,$3,$2)", generation, moved, enrolment)
	if got := read(); got == nil || !got.MovedAt.Equal(moved) || got.ReleaseOutcome != nil || got.ReleasedAt != nil {
		t.Fatalf("held migration = %+v", got)
	}
	for _, outcome := range []string{"incomplete", "ready"} {
		seed("UPDATE mdm_ade_managed_migrations SET release_outcome=$1,release_command_uuid=gen_random_uuid(),released_at=$2 WHERE enrolment_id=$3", outcome, released, enrolment)
		if got := read(); got == nil || got.ReleaseOutcome == nil || *got.ReleaseOutcome != outcome || got.ReleasedAt == nil || !got.ReleasedAt.Equal(released) {
			t.Fatalf("%s migration = %+v", outcome, got)
		}
	}
	seed("UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1", channel)
	if got := read(); got != nil {
		t.Fatalf("a later enrolment still reports the migration: %+v", got)
	}
}

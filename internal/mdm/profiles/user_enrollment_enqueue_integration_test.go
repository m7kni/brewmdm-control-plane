package profiles

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
)

// The profile command writer is the last place a command reaches the queue for a
// profile route. For a User Enrollment it refuses a command Apple's tables
// forbid, and one whose target cannot be read, before any queue row exists.
func TestEnqueueProfileCommandRefusesUserEnrollmentBeforeQueueing(t *testing.T) {
	t.Parallel()
	h := startProfileSchema(t)
	ctx := context.Background()
	store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	enqueue := func(enrolment uuid.UUID, requestType string) error {
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("profile assignment"), enrolment, uuid.New(), 1, uuid.New(), uuid.New(), uuid.Nil, uuid.NewString(), requestType, []byte("<plist/>"), time.Now())
		return err
	}
	queued := func(enrolment uuid.UUID) int {
		var n int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	forbidden := seedProfileDeliveryTarget(ctx, t, h)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, forbidden); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, forbidden); err != nil {
		t.Fatal(err)
	}
	if err := enqueue(forbidden, "EraseDevice"); !errors.Is(err, userenrollment.ErrRefused) || !errors.Is(err, schema.ErrUserEnrollmentForbidden) {
		t.Fatalf("EraseDevice for a User Enrollment: %v", err)
	}
	if n := queued(forbidden); n != 0 {
		t.Fatalf("refused command left %d queue rows", n)
	}

	unreadable := seedProfileDeliveryTarget(ctx, t, h)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform=NULL,model_family=NULL,operating_system=NULL,os_version=NULL WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, unreadable); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, unreadable); err != nil {
		t.Fatal(err)
	}
	if err := enqueue(unreadable, "InstallProfile"); !errors.Is(err, userenrollment.ErrRefused) {
		t.Fatalf("unreadable User Enrollment target: %v", err)
	}
	if n := queued(unreadable); n != 0 {
		t.Fatalf("unreadable target left %d queue rows", n)
	}
}

//go:build !no_testdb

package command

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// seedUserEnrollment makes seedQueueEnrolment's enrolment a personally owned
// device of the given platform.
func seedUserEnrollment(ctx context.Context, t *testing.T, h *testdb.Harness, channel, platform, family, osName string) uuid.UUID {
	t.Helper()
	enrolment := seedQueueEnrolment(ctx, t, h, channel)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform=$2,model_family=$3,operating_system=$4,os_version='27.0' WHERE device_channel_id=$1`, channel, platform, family, osName); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	return enrolment
}

func queuedRows(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID, commandUUID string) (queue, commands int) {
	t.Helper()
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1), (SELECT count(*) FROM mdm_commands WHERE command_uuid=$2)`, enrolment, commandUUID).Scan(&queue, &commands); err != nil {
		t.Fatal(err)
	}
	return queue, commands
}

// The generic queue writer refuses a command Apple's tables forbid on a User
// Enrollment before anything is queued, and still queues an allowed one.
func TestEnqueueRefusesUserEnrollmentForbiddenCommandBeforeQueueing(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	enrolment := seedUserEnrollment(ctx, t, h, "ue-enqueue", "ios", "iPhone", "iOS")
	queue := NewPostgresQueue(h.ApplicationPool())
	command := func(requestType string) QueueCommand {
		id := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": requestType}})
		if err != nil {
			t.Fatal(err)
		}
		return QueueCommand{EnrolmentID: enrolment, UUID: id, RequestType: requestType, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}
	}
	forbidden := command("EraseDevice")
	err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), forbidden)
	if !errors.Is(err, userenrollment.ErrRefused) || !errors.Is(err, schema.ErrUserEnrollmentForbidden) {
		t.Fatalf("EraseDevice on a User Enrollment: %v", err)
	}
	if rows, commands := queuedRows(ctx, t, h, enrolment, forbidden.UUID); rows != 0 || commands != 0 {
		t.Fatalf("refused command left %d queue rows and %d commands", rows, commands)
	}
	allowed := command("DeviceInformation")
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), allowed); err != nil {
		t.Fatalf("an allowed command was refused: %v", err)
	}
	if rows, _ := queuedRows(ctx, t, h, enrolment, allowed.UUID); rows != 1 {
		t.Fatalf("allowed command queued %d rows", rows)
	}
}

// SecurityInfo can report FileVault on the Mac device channel, but Apple
// withholds Recovery Lock state from User Enrollment.
func TestSecurityInfoUserEnrollmentDoesNotProjectRecoveryLock(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	queue := NewPostgresQueue(pool)
	const allowedPath = "SecurityInfo/SecurityInfo/FDE_Enabled"
	const recoveryLockPath = "SecurityInfo/SecurityInfo/IsRecoveryLockEnabled"
	for _, tc := range []struct {
		name string
		byod bool
	}{
		{name: "personal-mac", byod: true},
		{name: "organisation-mac"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var enrolment uuid.UUID
			identityKey := "UDID"
			if tc.byod {
				enrolment = seedUserEnrollment(ctx, t, h, tc.name, "macos", "Mac", "macOS")
				identityKey = "EnrollmentID"
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_kind,rights_mask) VALUES($1,'fixed-user-enrollment',0)`, enrolment); err != nil {
					t.Fatal(err)
				}
			} else {
				enrolment = seedQueueEnrolment(ctx, t, h, tc.name)
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS',os_version='27.0' WHERE device_channel_id=$1`, tc.name); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,1024)`, enrolment); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, tc.name); err != nil {
				t.Fatal(err)
			}
			id := enqueueInformationCommand(t, queue, enrolment, "SecurityInfo")
			raw, err := plist.Marshal(map[string]any{
				"CommandUUID": id, "Status": "Acknowledged", identityKey: tc.name,
				"SecurityInfo": map[string]any{"FDE_Enabled": true, "IsRecoveryLockEnabled": true},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: id, Status: "Acknowledged", Raw: raw}); err != nil {
				t.Fatal(err)
			}
			var fileVault, recoveryLock string
			err = pool.QueryRow(ctx, `SELECT
 COALESCE(max(f.value::text) FILTER (WHERE f.path=$3), ''),
 COALESCE(max(f.value::text) FILTER (WHERE f.path=$4), '')
 FROM mdm_inventory_facts f JOIN mdm_commands c ON c.id=f.command_id
 WHERE f.enrolment_id=$1 AND c.command_uuid=$2`, enrolment, id, allowedPath, recoveryLockPath).Scan(&fileVault, &recoveryLock)
			if err != nil || fileVault != "true" {
				t.Fatalf("FileVault observation = %q, want true: %v", fileVault, err)
			}
			if tc.byod && recoveryLock != "" {
				t.Fatal("User Enrollment projected forbidden Recovery Lock state")
			}
			if !tc.byod && recoveryLock != "true" {
				t.Fatalf("Device Enrollment Recovery Lock observation = %q, want true", recoveryLock)
			}
		})
	}
}

// The sealed writer refuses a User Enrollment target and leaves no command,
// queue entry or ciphertext behind.
func TestSealedWriteRefusesUserEnrollmentBeforeQueueing(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	factory := closedSealedTestFactory(ctx, t, h)
	enrolment := seedUserEnrollment(ctx, t, h, "ue-sealed", "macos", "Mac", "macOS")
	commandUUID := uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "SetRecoveryLock", "NewPassword": "sealed-canary"}})
	if err != nil {
		t.Fatal(err)
	}
	var prepared *SealedCommand
	if err := txentry.WithinEnvelopeResources(ctx, h.ApplicationPool(), factory.InstanceID(), func(scope *txentry.EnvelopeScope) error {
		cipher, openErr := factory.Open(ctx, scope)
		if openErr != nil {
			return openErr
		}
		defer cipher.Close()
		prepared, openErr = PrepareSealedCommand(ctx, scope, cipher, QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "SetRecoveryLock", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)})
		return openErr
	}); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writeErr := prepared.Write(ctx, tx, commandorigin.Automatic("fixture"))
	_ = tx.Rollback(ctx)
	if !errors.Is(writeErr, userenrollment.ErrRefused) || !errors.Is(writeErr, schema.ErrUserEnrollmentForbidden) {
		t.Fatalf("SetRecoveryLock on a User Enrollment: %v", writeErr)
	}
	if rows, commands := queuedRows(ctx, t, h, enrolment, commandUUID); rows != 0 || commands != 0 {
		t.Fatalf("refused sealed command left %d queue rows and %d commands", rows, commands)
	}
	var bodies int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_sealed_command_bodies`).Scan(&bodies); err != nil || bodies != 0 {
		t.Fatalf("sealed bodies = %d, error %v", bodies, err)
	}
}

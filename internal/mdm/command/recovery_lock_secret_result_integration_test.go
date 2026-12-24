//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/micromdm/plist"
)

// VerifyRecoveryLock carries the password too: like SetRecoveryLock, neither
// the database nor the queue admits anything but its sealed placeholder.
func TestVerifyRecoveryLockPlaintextRefused(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	commandUUID := uuid.NewString()
	raw, _ := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "VerifyRecoveryLock", "Password": "recovery-verify-canary"}})
	_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'VerifyRecoveryLock',$3,clock_timestamp()+interval '1 hour')`, uuid.New(), commandUUID, raw)
	var constraint *pgconn.PgError
	if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "mdm_commands_recovery_lock_verify_sealed_check" {
		t.Fatalf("database admitted a plaintext VerifyRecoveryLock body: %v", err)
	}
	enrolment := seedQueueEnrolment(ctx, t, h, "verify-plaintext")
	queue := NewPostgresQueue(h.ApplicationPool())
	if err = queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "VerifyRecoveryLock", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("queue admitted a plaintext VerifyRecoveryLock body: %v", err)
	}
	if err = queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "VerifyRecoveryLock", Raw: sealedPlaceholder("VerifyRecoveryLock"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("placeholder refused: %v", err)
	}
	// With no materialiser the placeholder is never sent: it parks.
	reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("placeholder delivered: %+v err=%v", reply.Command, err)
	}
}

type recordingCustody struct {
	results []SecretResult
	replies [][]byte
}

func (r *recordingCustody) Materialise(_ context.Context, _ pgx.Tx, d SecretDelivery) ([]byte, error) {
	return plist.Marshal(map[string]any{"CommandUUID": d.CommandUUID, "Command": map[string]any{"RequestType": d.RequestType, "NewPassword": "recovery-delivery-canary"}})
}

func (r *recordingCustody) ObserveSecretResult(_ context.Context, _ pgx.Tx, result SecretResult) error {
	r.results = append(r.results, result)
	r.replies = append(r.replies, append([]byte(nil), result.Reply...))
	return nil
}

// The custody owner of a Recovery Lock command observes its authenticated,
// in-flight answer, from the in-memory reply only; NotNow is not an answer,
// and durable result copies never carry the reply.
func TestSecretResultObserverReceivesRecoveryLockAnswers(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	enrolment := seedQueueEnrolment(ctx, t, h, "recovery-observer")
	custody := &recordingCustody{}
	queue := NewPostgresQueue(h.ApplicationPool()).WithSecretMaterialiser(SecretMaterialiserRoute{ByRequest: map[string]SecretMaterialiser{"VerifyRecoveryLock": custody}})
	commandUUID := uuid.NewString()
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "VerifyRecoveryLock", Raw: sealedPlaceholder("VerifyRecoveryLock"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
	if err != nil || reply.Command == nil || !bytes.Contains(reply.Body, []byte("recovery-delivery-canary")) || bytes.Contains(reply.Command.Raw, []byte("recovery-delivery-canary")) {
		t.Fatalf("delivery %+v err=%v", reply.Command, err)
	}
	answer := func(status string) {
		raw, _ := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": status, "PasswordVerified": true, "Echo": "recovery-reply-canary"})
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: status, Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	answer("NotNow")
	if len(custody.results) != 0 {
		t.Fatal("NotNow reached the custody owner")
	}
	if _, err = queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	answer("Acknowledged")
	if len(custody.results) != 1 {
		t.Fatalf("custody owner saw %d answers, want 1", len(custody.results))
	}
	got := custody.results[0]
	if got.Status != "Acknowledged" || got.RequestType != "VerifyRecoveryLock" || got.EnrolmentID != enrolment || got.DeviceChannelID != "recovery-observer" || got.CommandUUID != commandUUID || got.ReceivedAt.IsZero() {
		t.Fatalf("observed %+v", got)
	}
	if !bytes.Contains(custody.replies[0], []byte("PasswordVerified")) {
		t.Fatal("custody owner did not receive the reply")
	}
	var leaked bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_command_result_history WHERE position('recovery-reply-canary' in convert_from(raw_payload,'UTF8'))>0)
 OR EXISTS(SELECT 1 FROM mdm_command_results WHERE position('recovery-reply-canary' in convert_from(raw_payload,'UTF8'))>0)
 OR EXISTS(SELECT 1 FROM mdm_commands WHERE position('recovery-delivery-canary' in convert_from(raw_payload,'UTF8'))>0)`).Scan(&leaked); err != nil || leaked {
		t.Fatalf("a Recovery Lock request or reply reached durable storage (leaked=%v err=%v)", leaked, err)
	}
}

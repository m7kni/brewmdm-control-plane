package device

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

func TestOwnerRetirementAtomicallyRetiresExactCanonicalListAndReplaysReceipt(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	firstID, firstKey, firstSession, firstChallenge := seedRevocableDeviceForApprover(ctx, t, harness, owner.UserID)
	secondID, secondKey, secondSession, secondChallenge := seedRevocableDeviceForApprover(ctx, t, harness, owner.UserID)
	service := NewOwnerRetirementService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()), 2)
	idempotency := sha256.Sum256([]byte("retire-two"))
	fingerprint := sha256.Sum256([]byte("retire-two-request"))
	request := OwnerRetirementRequest{
		OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceIDs: []string{secondID, firstID},
		IdempotencyDigest: endpoint.IdempotencyDigest(idempotency[:]), RequestFingerprint: endpoint.RequestFingerprint(fingerprint[:]),
	}

	issued, err := service.Retire(ctx, request)
	if err != nil {
		t.Fatalf("Retire() error = %v", err)
	}
	if issued.ReceiptID == "" || issued.RetiredByOwnerUserID != owner.UserID || len(issued.Members) != 2 || issued.Members[0].DeviceID >= issued.Members[1].DeviceID || issued.RetiredAt.IsZero() {
		t.Fatalf("receipt = %#v", issued)
	}
	for _, expected := range []struct{ deviceID, keyID, sessionID, challengeID string }{
		{firstID, firstKey, firstSession, firstChallenge}, {secondID, secondKey, secondSession, secondChallenge},
	} {
		assertRevokedAuthority(ctx, t, harness, expected.deviceID, expected.keyID, expected.sessionID, expected.challengeID)
		var retiredBy string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT retired_by_owner_user_id::text FROM managed_endpoints WHERE id=$1 AND retired_at=revoked_at`, expected.deviceID).Scan(&retiredBy); err != nil || retiredBy != owner.UserID {
			t.Fatalf("retirement metadata for %s = %q, %v", expected.deviceID, retiredBy, err)
		}
	}
	replayed, err := service.Retire(ctx, request)
	if err != nil || replayed.ReceiptID != issued.ReceiptID || len(replayed.Members) != len(issued.Members) {
		t.Fatalf("replay = %#v, %v; want %#v", replayed, err, issued)
	}
	var receipts, members, audits, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM endpoint_retirement_receipts),
		(SELECT count(*) FROM endpoint_retirement_receipt_members),
		(SELECT count(*) FROM audit_events WHERE event_type='device.retirement.completed'),
		(SELECT count(*) FROM outbox_events)`).Scan(&receipts, &members, &audits, &outbox); err != nil {
		t.Fatalf("read retirement evidence: %v", err)
	}
	if receipts != 1 || members != 2 || audits != 1 || outbox != 1 {
		t.Fatalf("evidence receipts=%d members=%d audits=%d outbox=%d", receipts, members, audits, outbox)
	}
}

func TestOwnerRetirementEndsTheDevicesDirectoryAssignment(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, _, _, _ := seedRevocableDeviceForApprover(ctx, t, harness, owner.UserID)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_directory_assignments(id,device_id,kind,source,verified,started_at) VALUES($1,$2,'shared','manual',false,clock_timestamp() - interval '1 hour')`, uuid.NewString(), deviceID); err != nil {
		t.Fatalf("seed assignment: %v", err)
	}
	service := NewOwnerRetirementService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()), 2)
	idempotency := sha256.Sum256([]byte("retire-assigned"))
	fingerprint := sha256.Sum256([]byte("retire-assigned-request"))
	if _, err := service.Retire(ctx, OwnerRetirementRequest{
		OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceIDs: []string{deviceID},
		IdempotencyDigest: endpoint.IdempotencyDigest(idempotency[:]), RequestFingerprint: endpoint.RequestFingerprint(fingerprint[:]),
	}); err != nil {
		t.Fatalf("Retire() error = %v", err)
	}
	var live int
	var reason string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_directory_assignments WHERE device_id=$1 AND ended_at IS NULL), (SELECT end_reason FROM device_directory_assignments WHERE device_id=$1)`, deviceID).Scan(&live, &reason); err != nil || live != 0 || reason != "retired" {
		t.Fatalf("assignment after retirement live=%d reason=%q, %v; want ended as retired", live, reason, err)
	}
}

func TestOwnerRetirementRejectsDuplicateOverLimitAndChangedReplay(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, _, _, _ := seedRevocableDeviceForApprover(ctx, t, harness, owner.UserID)
	service := NewOwnerRetirementService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()), 1)
	idempotency := sha256.Sum256([]byte("retirement-input"))
	fingerprint := sha256.Sum256([]byte("retirement-input-request"))
	base := OwnerRetirementRequest{OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceIDs: []string{deviceID}, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]}
	duplicate := base
	duplicate.DeviceIDs = []string{deviceID, deviceID}
	if _, err := service.Retire(ctx, duplicate); !errors.Is(err, ErrDeviceRetirementConflict) {
		t.Fatalf("duplicate Retire() = %v, want conflict", err)
	}
	overLimit := base
	overLimit.DeviceIDs = []string{deviceID, uuid.NewString()}
	if _, err := service.Retire(ctx, overLimit); !errors.Is(err, ErrDeviceRetirementConflict) {
		t.Fatalf("over-limit Retire() = %v, want conflict", err)
	}
	if _, err := service.Retire(ctx, base); err != nil {
		t.Fatalf("initial Retire() = %v", err)
	}
	changed := base
	changedFingerprint := sha256.Sum256([]byte("changed"))
	changed.RequestFingerprint = endpoint.RequestFingerprint(changedFingerprint[:])
	if _, err := service.Retire(ctx, changed); !errors.Is(err, ErrDeviceRetirementConflict) {
		t.Fatalf("changed replay = %v, want conflict", err)
	}
	newIdempotency := sha256.Sum256([]byte("retirement-input-new-key"))
	newFingerprint := sha256.Sum256([]byte("retirement-input-new-request"))
	newRequest := base
	newRequest.IdempotencyDigest, newRequest.RequestFingerprint = newIdempotency[:], newFingerprint[:]
	if _, err := service.Retire(ctx, newRequest); !errors.Is(err, ErrDeviceRetirementConflict) {
		t.Fatalf("already-retired new request = %v, want conflict", err)
	}
}

func TestOwnerRetirementRollsBackWholeListWhenAnyTargetIsMissingOrTerminalizationFails(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, keyID, sessionID, challengeID := seedRevocableDeviceForApprover(ctx, t, harness, owner.UserID)
	idempotency := sha256.Sum256([]byte("retirement-rollback"))
	fingerprint := sha256.Sum256([]byte("retirement-rollback-request"))
	request := OwnerRetirementRequest{OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceIDs: []string{deviceID, uuid.NewString()}, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]}
	service := NewOwnerRetirementService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()), 2)
	if _, err := service.Retire(ctx, request); !errors.Is(err, ErrDeviceRetirementNotFound) {
		t.Fatalf("missing target Retire() = %v, want not found", err)
	}
	assertActiveAuthority(ctx, t, harness, deviceID, keyID, sessionID, challengeID)
	request.DeviceIDs = []string{deviceID}
	service = NewOwnerRetirementService(harness.ApplicationPool(), audit.NewPostgresAppender(), failingAuthorityTerminalizer{err: errors.New("terminalizer unavailable")}, 2)
	if _, err := service.Retire(ctx, request); !errors.Is(err, ErrDeviceRetirementUnavailable) {
		t.Fatalf("terminalization failure Retire() = %v, want unavailable", err)
	}
	assertActiveAuthority(ctx, t, harness, deviceID, keyID, sessionID, challengeID)
}

// Device retirement needs no step-up (#1550), so a replay on a session whose
// sign-in proof is a day old succeeds. The device.revoke capability is still
// required, replay included.
func TestOwnerRetirementRequiresDeviceRevokeCapabilityEvenForReplay(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, _, _, _ := seedRevocableDeviceForApprover(ctx, t, harness, owner.UserID)
	idempotency := sha256.Sum256([]byte("retirement-freshness"))
	fingerprint := sha256.Sum256([]byte("retirement-freshness-request"))
	request := OwnerRetirementRequest{OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceIDs: []string{deviceID}, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]}
	service := NewOwnerRetirementService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()), 1)
	if _, err := service.Retire(ctx, request); err != nil {
		t.Fatalf("initial Retire() = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, owner.ID); err != nil {
		t.Fatalf("age the passkey proof: %v", err)
	}
	if _, err := service.Retire(ctx, request); err != nil {
		t.Fatalf("aged-proof replay Retire() = %v, want the routine replay", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, owner.UserID); err != nil {
		t.Fatalf("remove device.revoke: %v", err)
	}
	if _, err := service.Retire(ctx, request); !errors.Is(err, ErrDeviceRetirementForbidden) {
		t.Fatalf("replay Retire() without device.revoke = %v, want forbidden", err)
	}
}

func TestOwnerRetirementOverlappingReverseListsSerializeWithoutPartialCommit(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	firstID, _, _, _ := seedRevocableDeviceForApprover(ctx, t, harness, owner.UserID)
	secondID, _, _, _ := seedRevocableDeviceForApprover(ctx, t, harness, owner.UserID)
	service := NewOwnerRetirementService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()), 2)
	requests := make([]OwnerRetirementRequest, 2)
	for index, ids := range [][]string{{firstID, secondID}, {secondID, firstID}} {
		idempotency := sha256.Sum256([]byte("overlap-idempotency-" + string(rune('a'+index))))
		fingerprint := sha256.Sum256([]byte("overlap-fingerprint-" + string(rune('a'+index))))
		requests[index] = OwnerRetirementRequest{OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceIDs: ids, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]}
	}
	start := make(chan struct{})
	errs := make(chan error, len(requests))
	var wait sync.WaitGroup
	for _, request := range requests {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_, err := service.Retire(ctx, request)
			errs <- err
		}()
	}
	close(start)
	wait.Wait()
	close(errs)
	succeeded, conflicted := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrDeviceRetirementConflict):
			conflicted++
		default:
			t.Fatalf("overlapping Retire() = %v", err)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("overlapping outcomes succeeded=%d conflicted=%d", succeeded, conflicted)
	}
	var receipts, members int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM endpoint_retirement_receipts),
		(SELECT count(*) FROM endpoint_retirement_receipt_members)`).Scan(&receipts, &members); err != nil {
		t.Fatalf("read overlapping evidence: %v", err)
	}
	if receipts != 1 || members != 2 {
		t.Fatalf("overlapping evidence receipts=%d members=%d", receipts, members)
	}
}

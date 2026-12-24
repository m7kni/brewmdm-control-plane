package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

// The positive control deliberately stops at custody after fresh authorization.
// Ending the same identity must prevent even that first private-key action.
func TestMDMPushOnboardingRechecksOwnerBeforeCustody(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startLedgerSchemaHarness(t)
	session, identity := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	custody := &countingMDMCustody{}
	signer, err := onboarding.NewSigningClient("https://signing.example.test/sign", &http.Client{}, mdmTestBearer{})
	if err != nil {
		t.Fatal(err)
	}
	service, err := httpapi.NewMDMPushOnboardingService(harness.ApplicationPool(), custody, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Start(ctx, session, "test-idempotency-key"); !errors.Is(err, onboarding.ErrUnavailable) || custody.calls != 1 {
		t.Fatalf("authorized custody control calls=%d error=%v", custody.calls, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, "UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1", identity); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Start(ctx, session, "test-idempotency-key"); !errors.Is(err, httpapi.ErrOwnerEnrollmentForbidden) || custody.calls != 1 {
		t.Fatalf("revoked owner calls=%d error=%v", custody.calls, err)
	}
	if err := service.Import(ctx, session, uuid.NewString(), []byte("public certificate"), "account"); !errors.Is(err, httpapi.ErrOwnerEnrollmentForbidden) {
		t.Fatalf("revoked owner import: %v", err)
	}
}

// A proof that expires while an authority lock is held must not reach custody.
// The pre-lock clock is retained as a counterfactual: it would accept the proof.
func TestMDMPushCustodyFreshnessAfterAuthorityLock(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	session, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	custody := &countingMDMCustody{}
	signer, err := onboarding.NewSigningClient("https://signing.example.test/sign", &http.Client{}, mdmTestBearer{})
	if err != nil {
		t.Fatal(err)
	}
	service, err := httpapi.NewMDMPushOnboardingService(h.ApplicationPool(), custody, signer)
	if err != nil {
		t.Fatal(err)
	}
	// Push custody is routine since owner decision P4 (#1550), so the
	// boundary crossed during the lock wait is the session's own expiry.
	var expiresAt, before time.Time
	err = h.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET absolute_expires_at=clock_timestamp()+interval '3 seconds',idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1 RETURNING absolute_expires_at, clock_timestamp()`, session.ID).Scan(&expiresAt, &before)
	if err != nil {
		t.Fatal(err)
	}
	live := func(at time.Time) bool { return at.Before(expiresAt) }
	if !live(before) {
		t.Fatal("pre-lock control must be live")
	}
	blocker, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(ctx) //nolint:errcheck
	var pid int
	if err = blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err = blocker.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, session.UserID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, e := service.Start(ctx, session, "test-idempotency-key"); done <- e }()
	awaitPushStatusBlock(ctx, t, h, pid, "SELECT id FROM users WHERE id=$1 FOR UPDATE")
	var blockedAt time.Time
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&blockedAt); err != nil {
		t.Fatal(err)
	}
	if !live(blockedAt) {
		t.Fatal("lock was observed after the session expired")
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var after time.Time
	for {
		if err = h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if !live(after) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("expiry boundary not reached")
		case <-ticker.C:
		}
	}
	wantAllowed := live(after)
	if err = blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if (errors.Is(err, httpapi.ErrOwnerEnrollmentForbidden) == wantAllowed) || custody.calls != 0 {
			t.Fatalf("post-lock custody calls=%d err=%v", custody.calls, err)
		}
	case <-ctx.Done():
		t.Fatal("custody did not finish")
	}
	t.Logf("expiry pre-lock=%s post-lock=%s expiry=%s", before.UTC(), after.UTC(), expiresAt.UTC())
}

type mdmTestBearer struct{}

func (mdmTestBearer) Bearer(context.Context) (string, error) {
	return "", errors.New("unexpected signer access")
}

type countingMDMCustody struct{ calls int }

func (c *countingMDMCustody) GenerateAndStore(context.Context, uuid.UUID) (onboarding.Coordinate, error) {
	c.calls++
	return onboarding.Coordinate{}, onboarding.ErrUnavailable
}

func (*countingMDMCustody) PublicKey(context.Context, onboarding.Coordinate) (crypto.PublicKey, error) {
	return nil, onboarding.ErrUnavailable
}

func (*countingMDMCustody) CreateCSR(context.Context, onboarding.Coordinate) ([]byte, error) {
	return nil, onboarding.ErrUnavailable
}

func (*countingMDMCustody) StoreCertificate(context.Context, uuid.UUID, onboarding.Coordinate, []byte) (onboarding.Coordinate, error) {
	return onboarding.Coordinate{}, onboarding.ErrUnavailable
}

// A second connection must see the pending row during HTTP, and a failed signer
// must leave it recoverable without generating another custody key.
func TestMDMPushOnboardingCommitsBeforeSigningAndRecovers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startLedgerSchemaHarness(t)
	session, identity := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	custody := &pendingMDMCustody{}
	calls := 0
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var retained []byte
		if err := harness.ApplicationPool().QueryRow(ctx, "SELECT csr_der FROM mdm_push_onboarding_sessions WHERE singleton=true").Scan(&retained); err != nil {
			t.Errorf("signer cannot see committed session: %v", err)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(body, retained) || !bytes.Equal(body, []byte("public CSR transaction fixture")) {
			t.Errorf("signer did not receive retained CSR: read error %v", err)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer receiver.Close()
	signer, err := onboarding.NewSigningClient(receiver.URL+"/sign", receiver.Client(), pendingMDMBearer{})
	if err != nil {
		t.Fatal(err)
	}
	service, err := httpapi.NewMDMPushOnboardingService(harness.ApplicationPool(), custody, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Start(ctx, session, "transaction-test-idempotency"); !errors.Is(err, onboarding.ErrSigningUnavailable) {
		t.Fatalf("Start: %v", err)
	}
	if calls != 1 || custody.calls != 1 {
		t.Fatalf("start calls signer=%d custody=%d", calls, custody.calls)
	}
	var before, after string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT onboarding_id::text FROM mdm_push_onboarding_sessions WHERE singleton=true").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Recover(ctx, session); !errors.Is(err, onboarding.ErrSigningUnavailable) {
		t.Fatalf("Recover: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT onboarding_id::text FROM mdm_push_onboarding_sessions WHERE singleton=true").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || custody.calls != 1 || before != after {
		t.Fatalf("recovery changed session or custody: signer=%d custody=%d", calls, custody.calls)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, "UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1", identity); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Recover(ctx, session); !errors.Is(err, httpapi.ErrOwnerEnrollmentForbidden) {
		t.Fatalf("revoked recovery: %v", err)
	}
	if calls != 2 || custody.calls != 1 {
		t.Fatal("revoked recovery reached signer or custody")
	}
}

type pendingMDMCustody struct{ countingMDMCustody }

func (c *pendingMDMCustody) GenerateAndStore(context.Context, uuid.UUID) (onboarding.Coordinate, error) {
	c.calls++
	return onboarding.Coordinate{Reference: "test/instance", VersionLocator: "test/immutable"}, nil
}

func (*pendingMDMCustody) CreateCSR(context.Context, onboarding.Coordinate) ([]byte, error) {
	return []byte("public CSR transaction fixture"), nil
}

type pendingMDMBearer struct{}

func (pendingMDMBearer) Bearer(context.Context) (string, error) {
	return "bmv1.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", nil
}

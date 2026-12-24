package enrolmentlife

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	wire "github.com/micromdm/nanomdm/mdm"
)

type gatedLifecycleAudit struct {
	entered chan struct{}
	release chan struct{}
}

func (g gatedLifecycleAudit) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	close(g.entered)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-g.release:
		return nil
	}
}

func TestRetirementSerializesAuthenticateRenewalTokenUpdateAndEscrow(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	owner := lifecycleOwner(t, h)
	other := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := checkin.NewPostgresService(h.ApplicationPool(), nil)
	c.RequireIssuedIdentity()
	// Isolate the signed escrow contender's physical backend. This does not
	// replace preparation or its transaction; MaxConns1 makes its PG wait
	// independently attributable rather than inferred from aggregate silence.
	cfg := h.ApplicationPool().Config()
	cfg.MaxConns, cfg.MinConns = 1, 0
	escrowPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer escrowPool.Close()
	escrowService := retirementCheckin(ctx, t, escrowPool)
	var escrowPID int
	if err = escrowPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&escrowPID); err != nil {
		t.Fatal(err)
	}
	owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	gate := gatedLifecycleAudit{entered: make(chan struct{}), release: make(chan struct{})}
	service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: gate}}
	retirementDone := make(chan error, 1)
	go func() {
		_, err := service.Retire(ctx, RetirementRequest{IssueRequest: owner, EnrolmentID: f.target})
		retirementDone <- err
	}()
	select {
	case <-gate.entered:
	case err := <-retirementDone:
		t.Fatalf("retirement before barrier=%v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	released := false
	defer func() {
		if !released {
			close(gate.release)
		}
	}()
	device := wire.Enrollment{UDID: f.channel}
	type outcome struct {
		name string
		err  error
	}
	results := make(chan outcome, 6)
	launch := func(name string, fn func() error) { go func() { results <- outcome{name, fn()} }() }
	launch("Authenticate", func() error {
		return c.AuthenticateWithCertificate(ctx, f.certificate, &wire.Authenticate{Enrollment: device})
	})
	launch("foreign unbound sibling", func() error {
		return c.AuthenticateWithCertificate(ctx, f.sibling, &wire.Authenticate{Enrollment: wire.Enrollment{UDID: "synthetic-racing-foreign-channel"}})
	})
	launch("TokenUpdate user creation", func() error {
		return c.TokenUpdateWithCertificate(ctx, f.certificate, &wire.TokenUpdate{Enrollment: wire.Enrollment{UDID: f.channel, UserID: "new-racing-user"}, Topic: "topic", PushMagic: "magic", Token: []byte{0}})
	})
	launch("renewal", func() error {
		return enrol.NewPostgresIdentityStore(h.ApplicationPool()).RecordRenewedCertificate(ctx, f.certificate, &x509.Certificate{Raw: []byte("racing-renewal"), NotAfter: time.Now().Add(time.Hour)})
	})
	launch("escrow", func() error {
		return escrowService.SetBootstrapTokenWithCertificate(ctx, f.certificate, &wire.SetBootstrapToken{Enrollment: device, BootstrapToken: wire.BootstrapToken{BootstrapToken: []byte("racing-bootstrap")}})
	})
	other.IdempotencyDigest, other.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	launch("different-key retirement", func() error {
		_, err := (&Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}).Retire(ctx, RetirementRequest{IssueRequest: other, EnrolmentID: f.target})
		return err
	})
	// PostgreSQL itself confirms every contender is waiting at an advisory lock;
	// a scheduler sleep is not accepted as evidence that the race was exercised.
	deadline := time.Now().Add(8 * time.Second)
	for {
		var waiting int
		var escrowWaiting bool
		if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())),EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted) AND cardinality(pg_blocking_pids($1))>0`, escrowPID).Scan(&waiting, &escrowWaiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= 6 && escrowWaiting {
			t.Logf("all %d retirement contenders at PG advisory barriers; signed escrow backend %d has an observed blocker", waiting, escrowPID)
			break
		}
		select {
		case early := <-results:
			t.Fatalf("%s crossed held retirement barrier: %v", early.name, early.err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d retirement contenders reached advisory barriers", waiting)
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(gate.release)
	released = true
	if err := <-retirementDone; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		result := <-results
		expected := checkin.ErrUnauthenticated
		if result.name == "foreign unbound sibling" {
			expected = mdmboundary.ErrEnrolmentRetired
		}
		if result.name == "renewal" {
			expected = enrol.ErrIdentityRefused
		}
		if result.name == "different-key retirement" {
			expected = ErrConflict
		}
		if !errors.Is(result.err, expected) {
			t.Fatalf("%s after retirement=%v", result.name, result.err)
		}
	}
	var enabled, identities, escrow, receipts int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolments WHERE enabled),(SELECT count(*) FROM mdm_scep_identities),(SELECT count(*) FROM mdm_device_escrow),(SELECT count(*) FROM mdm_enrolment_retirement_receipts)`).Scan(&enabled, &identities, &escrow, &receipts); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 || identities != 2 || escrow != 0 || receipts != 1 {
		t.Fatalf("post-retirement writes survived: %d %d %d %d", enabled, identities, escrow, receipts)
	}
}

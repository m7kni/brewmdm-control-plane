package cohort

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The publishing Owner signs in again while a publication is being accepted.
// The sign-in holds the connection and the identity before the publication
// reaches them, and takes the user only once the publication waits for it. A
// publication that took the user first would now hold what the sign-in needs,
// and Postgres would abort one of them (#1669).
func TestOIDCPublicationDoesNotDeadlockASignIn(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx, identity := oidcLockOrderFixture(t, service, h, owner)
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	var publication Publication
	publishSignInRace(t, h, owner, identity, func() (err error) {
		publication, err = service.Publish(ctx, owner, preview.ID, "")
		return err
	})
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_publications WHERE id=$1 AND preview_id=$2 AND oidc_identity_id=$3`, publication.ID, preview.ID, identity); got != 1 {
		t.Fatalf("publication with its OIDC provenance = %d, want 1", got)
	}
}

// Withdrawing every target records a publication of its own.
func TestOIDCWithdrawalDoesNotDeadlockASignIn(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	service.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	_, item := acceptRegression(t, service, owner, request, "")
	if err := service.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	ctx, identity := oidcLockOrderFixture(t, service, h, owner)
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	input := WithdrawalRequest{DeclarationID: request.Workloads[0].SourceID, PreviewID: preview.ID}
	view, err := withdrawer.PreviewWithdrawal(ctx, owner, input)
	if err != nil {
		t.Fatal(err)
	}
	input.SetToken = view.SetToken
	var result WithdrawalResult
	publishSignInRace(t, h, owner, identity, func() (err error) {
		result, err = withdrawer.WithdrawAll(ctx, owner, input, "oidc-withdrawal-lock-order")
		return err
	})
	if result.PublicationID == nil || result.Withdrawn != (WithdrawalCounts{Cohort: 1}) {
		t.Fatalf("withdrawal = %+v", result)
	}
}

// oidcLockOrderFixture returns the identity that proved the owner's session, and
// lets a lock wait outlast a loaded host: the lock order is under test, not the
// bound.
func oidcLockOrderFixture(t *testing.T, service *Service, h *testdb.Harness, owner auth.Session) (context.Context, uuid.UUID) {
	t.Helper()
	service.limits.LockTimeoutMilliseconds = 30_000
	return t.Context(), testdb.EnsureIdentity(t.Context(), t, h.MigrationPool(), owner.UserID)
}

// publishSignInRace runs publish against a sign-in of the same Owner that
// already holds the connection and the identity. It completes the sign-in once
// publish waits for it, and requires both to commit.
func publishSignInRace(t *testing.T, h *testdb.Harness, owner auth.Session, identity uuid.UUID, publish func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	signIn, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signIn.Rollback(context.WithoutCancel(ctx)) }()
	for _, statement := range []string{
		`SELECT connection.id FROM oidc_connections AS connection JOIN oidc_identities AS identity ON identity.connection_id = connection.id WHERE identity.id = $1 FOR UPDATE OF connection`,
		`SELECT id FROM oidc_identities WHERE id = $1 FOR UPDATE`,
	} {
		if _, err := signIn.Exec(ctx, statement, identity); err != nil {
			t.Fatal(err)
		}
	}
	published := make(chan error, 1)
	go func() { published <- publish() }()
	for waiting := false; !waiting; {
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))`, signIn.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-published:
			t.Fatalf("publication finished before it waited for the sign-in: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	// The sign-in must reach the identity at once. Were it held by the waiting
	// publication, Postgres might still abort the publication, and its refusal
	// would hide the deadlock.
	if _, err := signIn.Exec(ctx, `SELECT id FROM oidc_identities WHERE id = $1 FOR UPDATE NOWAIT`, identity); err != nil {
		t.Errorf("the waiting publication already held the identity: %v", err)
		_ = signIn.Rollback(ctx)
		t.Fatalf("publication = %v, want accepted", <-published)
	}
	minted, signInErr := auth.MintOIDCGeneralSessionV1(ctx, signIn, uuid.MustParse(owner.UserID), identity, rand.Reader)
	if signInErr == nil {
		signInErr = signIn.Commit(ctx)
	} else {
		_ = signIn.Rollback(ctx)
	}
	publishErr := <-published
	if signInErr != nil {
		t.Fatalf("sign-in = %v (publication = %v), want it to commit", signInErr, publishErr)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM sessions WHERE id=$1 AND oidc_identity_id=$2 AND revoked_at IS NULL`, minted.Session.ID, identity); got != 1 {
		t.Fatalf("signed-in sessions = %d, want 1", got)
	}
	if publishErr != nil {
		t.Fatalf("publication = %v, want accepted", publishErr)
	}
}

//go:build brewmdm_ade_fixture

// Synthetic MachineInfo comes from tools/adefixture, verified through machineinfo.NewFixtureVerifier.
// Run with -tags=http2legacy,brewmdm_ade_fixture; the gate compiles this file but does not run its tests.
package enrol

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// Exercise the complete claims -> Issue -> BeginReservation ->
// ReadBridgeAssignment path, not only the private reservation stage. A late
// profile download must queue behind a waiting writer while an earlier reader
// still holds its fence. Removing the reservation's first-lock fence lets the
// row-only assignment reader overtake the writer and deliver a signed profile.
func TestADEIssuerFixtureDoesNotOvertakeSyncWriter(t *testing.T) {
	t.Parallel()
	f := newIssuerFixture(t)
	claims := f.claims(t, "valid.cms")
	p, err := f.prep.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	facts := p.Facts()
	p.Close()
	holder, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if err = adesync.HoldBridgeAssignmentFence(f.ctx, holder, facts.ServerID); err != nil {
		t.Fatal(err)
	}
	store, err := adesync.NewPostgresStore(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		written <- store.SaveAssignment(f.ctx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, "profile", map[string]string{"OTHER": "FAILED"}, 1)
	}()
	waiters := func() int {
		var n int
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for waiters() < 1 {
		select {
		case err := <-written:
			t.Fatalf("writer did not queue behind earlier fence reader: %v", err)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	type issued struct {
		profile Profile
		err     error
	}
	delivered := make(chan issued, 1)
	go func() { p, _, err := f.issuer.Issue(f.ctx, claims); delivered <- issued{p, err} }()
	for waiters() < 2 {
		select {
		case out := <-delivered:
			clear(out.profile.Payload)
			clear(out.profile.Signed)
			t.Fatalf("full issuer completed before the already queued sync-state writer (err=%v): row-only assignment readers can starve it", out.err)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err = holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-written; err != nil {
		t.Fatal("writer", err)
	}
	select {
	case out := <-delivered:
		if out.err != nil {
			t.Fatal("issuer after writer", out.err)
		}
		assertIssuerOutput(t, f, out.profile)
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
}

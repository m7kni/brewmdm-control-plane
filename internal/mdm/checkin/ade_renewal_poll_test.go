package checkin

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/nanomdm/mdm"
)

// A renewal stopped at its custody INSERT already owns its credential prefix.
// An authenticated command poll on an active ADE enrolment must still commit:
// that enrolment is not in the renewal trigger's clear set. A bare row probe
// would miss the actual poll's channel, lineage and signer lock prefix.
func TestADERenewalDoesNotBlockCommandPoll(t *testing.T) {
	t.Parallel()
	for _, legacy := range []bool{false, true} {
		name := "prepared"
		if legacy {
			name = "legacy"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			graph, seeded, id := activeADEBridge(ctx, t)
			importer := seeded.separateCustody(t, graph)
			if legacy {
				var err error
				importer.custody, err = ade.NewPostgresTokenCustody(graph.f.h.ApplicationPool(), graph.f.manager)
				if err != nil {
					t.Fatal(err)
				}
			}
			hold := holdTokenCustody(ctx, t, graph)
			imported := make(chan error, 1)
			go func() { _, err := importer.tryReimport(ctx); imported <- err }()
			waitForLockWaitersOr(ctx, t, graph, 1, imported)
			pollCtx, stopPoll := context.WithTimeout(ctx, 2*time.Second)
			queue := command.NewPostgresQueue(graph.f.h.ApplicationPool())
			_, pollErr := queue.ReportAndNextWithCertificate(pollCtx, id, graph.f.cert, &mdm.Enrollment{UDID: graph.f.channel}, command.Result{Status: "Idle"})
			stopPoll()
			// Only release the import after the poll has returned: completion caused
			// by releasing this barrier is not evidence of independent progress.
			if err := hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			importErr := <-imported
			if pollErr != nil {
				t.Fatalf("same-organisation renewal blocked the authenticated command poll while holding its credential prefix: %v", pollErr)
			}
			if importErr != nil {
				t.Fatal("renewal", importErr)
			}
			if !readTargetADE(ctx, t, graph, id) || adeBridgeState(ctx, t, graph) != "active" {
				t.Fatal("renewal lost active ADE eligibility")
			}
		})
	}
}

// Authenticate through the signed producer, retaining a disabled native UUID
// that the first TokenUpdate can activate. No eligibility bit is seeded.
func authenticatePendingADEEnrolment(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) uuid.UUID {
	t.Helper()
	requireSignedStatus(ctx, t, graph.transport, adeAuthenticate(graph.f.channel), 200)
	id := uuid.New()
	if _, err := graph.f.h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, id, graph.f.channel); err != nil {
		t.Fatal(err)
	}
	return id
}

// Between the waiting clear-set observation and its credential prefix, an
// activation can commit a new eligible row. The held-prefix recheck must refuse
// without waiting if another transaction now owns that row. Finish the import's
// pre-exchange checks before activation takes the credential prefix.
func TestADEImportRechecksNewEligibilityRowsWithoutWaiting(t *testing.T) {
	t.Parallel()
	for _, legacy := range []bool{false, true} {
		name := "prepared"
		if legacy {
			name = "legacy"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			seeded := seedOwnedIssuedADE(t, graph)
			id := authenticatePendingADEEnrolment(ctx, t, graph)
			importer := seeded.separateCustody(t, graph)
			if legacy {
				var err error
				// The final import must override a non-RC pool default; otherwise
				// its second observation misses the activation committed below.
				pool := isolationPool(ctx, t, graph, "repeatable read", nil)
				importer.custody, err = ade.NewPostgresTokenCustody(pool, graph.f.manager)
				if err != nil {
					t.Fatal(err)
				}
			}
			config := otherAccount
			wire := config.Transport
			atAccount, resume := make(chan struct{}, 1), make(chan struct{})
			config.Transport = ownedProviderWire(func(r *http.Request) (*http.Response, error) {
				response, err := wire.RoundTrip(r)
				if err == nil && r.URL.Path == "/account" {
					atAccount <- struct{}{}
					select {
					case <-resume:
					case <-ctx.Done():
						return response, ctx.Err()
					}
				}
				return response, err
			})
			imported := make(chan error, 1)
			go func() { _, err := importer.tryReimportWith(ctx, config, otherAccountOptions); imported <- err }()
			select {
			case <-atAccount:
			case err := <-imported:
				t.Fatal("import before account barrier", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			hold := holdBridge(ctx, t, graph, "authenticated")
			activated := make(chan signedReply, 1)
			go func() {
				activated <- runSignedCheckin(ctx, graph.transport, raceToken(t, graph.f.channel, "new-clear-row"))
			}()
			waitForLockWaiters(ctx, t, graph, 1)
			// Queue on the same onboarding lock the import needs. Activation
			// releases that lock and the enrolment together. Waiters on two
			// different locks have no guaranteed order of resumption.
			gate, err := graph.f.h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.Rollback(context.Background()) }()
			locked := make(chan error, 1)
			go func() {
				defer close(locked)
				_, err := gate.Exec(ctx, `SELECT pg_advisory_xact_lock(248159)`)
				locked <- err
			}()
			defer func() {
				cancel()
				for range locked { // Finish Exec before any deferred rollback.
				}
			}()
			waitForLockWaitersOr(ctx, t, graph, 2, locked)
			close(resume)
			waitForLockWaitersOr(ctx, t, graph, 3, imported)
			if err = hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if reply := <-activated; reply.err != nil || reply.status != 200 {
				t.Fatalf("activation: %+v", reply)
			}
			if err = <-locked; err != nil {
				t.Fatal("onboarding lock", err)
			}
			row, err := graph.f.h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = row.Rollback(context.Background()) }()
			var got string
			if err := row.QueryRow(ctx, `SELECT id::text FROM mdm_enrolments WHERE id=$1 FOR UPDATE`, id).Scan(&got); err != nil {
				t.Fatal("newly active enrolment holder", err)
			}
			if err := gate.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			importErr := requireNoLockWaitUntil(ctx, t, graph, "token import behind its credential prefix", imported)
			if err = row.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(importErr, ade.ErrStaleImport) {
				t.Fatalf("new clear-set row must refuse as stale, not wait or commit: %v", importErr)
			}
			if !readTargetADE(ctx, t, graph, id) || adeBridgeState(ctx, t, graph) != "active" {
				t.Fatal("refused import changed active eligibility")
			}
		})
	}
}

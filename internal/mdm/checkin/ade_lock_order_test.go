package checkin

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/micromdm/nanomdm/test/protocol"
)

// BMC-0338: an ADE check-in or SCEP issuance holds the device's enrolment rows
// before it takes the ADE credential and sync-state locks, while the BMC-0333
// eligibility clears update enrolment rows from a token import or a sync that
// already holds those ADE locks. These tests run the opposite orders on the
// production check-in, custody and sync paths on application pools.

func databaseDeadlocks(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) int64 {
	t.Helper()
	var n int64
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// requireNoDeadlock fails when PostgreSQL detected a deadlock (40P01) in this
// database since before. A session reports its statistics within about a
// second of going idle, so the counter is watched for three seconds.
func requireNoDeadlock(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, before int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if n := databaseDeadlocks(ctx, t, graph); n != before {
			t.Fatalf("PostgreSQL detected %d deadlock(s) (40P01) between the operations", n-before)
		}
		if time.Now().After(deadline) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// reenrolADE issues a second ADE identity and bridge for the active bridge's
// device channel and serial, as a new ADE profile and SCEP issuance would, and
// returns the transport that signs with it.
func reenrolADE(t *testing.T, graph *ownedCheckinGraph, seeded *ownedADEAssignment) *protocol.Transport {
	t.Helper()
	transport, cert := issuedSignerTransport(t, graph.f.h, graph.server)
	seedOwnedIssuedBridge(t, graph, seeded, cert)
	return transport
}

// separateCustody returns the same assignment state with token custody on
// the harness application pool. The fixture pool holds one connection, so an
// import on it would queue for the connection, not the lock.
func (a *ownedADEAssignment) separateCustody(t *testing.T, graph *ownedCheckinGraph) *ownedADEAssignment {
	t.Helper()
	pool := graph.f.h.ApplicationPool()
	preparation, err := ade.NewCredentialPreparation(pool, graph.f.p.factory, graph.f.p.instance)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := ade.NewPreparedTokenCustody(pool, preparation)
	if err != nil {
		t.Fatal(err)
	}
	other := *a
	other.custody = custody
	return &other
}

// holdTokenCustody blocks the token row INSERT that a token import makes once
// it already holds the ADE credential locks; reads of the table still pass.
func holdTokenCustody(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) pgx.Tx {
	t.Helper()
	hold, err := graph.f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hold.Rollback(context.Background()) })
	if _, err = hold.Exec(ctx, `LOCK TABLE mdm_ade_token_custody IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	return hold
}

// holdBridge blocks an activation on the fixture bridge row after it has taken
// the ADE credential and sync-state locks.
func holdBridge(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, want string) pgx.Tx {
	t.Helper()
	hold, err := graph.f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hold.Rollback(context.Background()) })
	var state string
	if err = hold.QueryRow(ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE claimed_udid=$1 FOR UPDATE`, graph.f.channel).Scan(&state); err != nil || state != want {
		t.Fatal("bridge hold", state, err)
	}
	return hold
}

func bridgeStates(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) map[string]int {
	t.Helper()
	rows, err := graph.f.h.MigrationPool().Query(ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE claimed_udid=$1`, graph.f.channel)
	if err != nil {
		t.Fatal(err)
	}
	states, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, state := range states {
		out[state]++
	}
	return out
}

func adeAuthenticate(channel string) map[string]any {
	return map[string]any{"MessageType": "Authenticate", "UDID": channel}
}

// AC1, import side: the token import holds the ADE credential locks when the
// re-enrolment Authenticate of a device whose enrolment is still ade=true
// arrives. The import's clear must not deadlock with the Authenticate, which
// holds that enrolment row.
func TestADEReenrolAuthenticateAgainstTokenImportLockOrder(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	graph, seeded, id := activeADEBridge(ctx, t)
	transport := reenrolADE(t, graph, seeded)
	importer := seeded.separateCustody(t, graph)
	before := databaseDeadlocks(ctx, t, graph)
	hold := holdTokenCustody(ctx, t, graph)
	imported := make(chan error, 1)
	go func() { _, err := importer.tryReimportWith(ctx, otherAccount, otherAccountOptions); imported <- err }()
	waitForLockWaitersOr(ctx, t, graph, 1, imported)
	authenticated := make(chan signedReply, 1)
	go func() { authenticated <- runSignedCheckin(ctx, transport, adeAuthenticate(graph.f.channel)) }()
	waitForLockWaiters(ctx, t, graph, 2)
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	importErr, reply := <-imported, <-authenticated
	requireNoDeadlock(ctx, t, graph, before)
	if importErr != nil {
		t.Fatal("token import", importErr)
	}
	if reply.err != nil {
		t.Fatal("re-enrolment Authenticate transport", reply.err)
	}
	// The import committed first: it cleared the active bridge's bit, and the
	// Authenticate, prepared against the replaced credential, is refused.
	if readTargetADE(ctx, t, graph, id) || channelADE(ctx, t, graph) {
		t.Fatal("the token import left ade=true")
	}
	if states := bridgeStates(ctx, t, graph); states["active"] != 1 || states["reserved"] != 1 {
		t.Fatalf("re-enrolment under a replaced credential changed the bridges: %v", states)
	}
}

// AC1, sync side: a sync that holds the sync-state lock and loses the active
// bridge's assignment commits while the re-enrolment Authenticate is in
// flight. Its deferred clear must not deadlock with the Authenticate.
func TestADEReenrolAuthenticateAgainstSyncClearLockOrder(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	graph, seeded, id := activeADEBridge(ctx, t)
	transport := reenrolADE(t, graph, seeded)
	before := databaseDeadlocks(ctx, t, graph)
	concurrent := seeded.separatePool(t, graph)
	tx, err := concurrent.store.BeginSync(ctx, concurrent.binding)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close(ctx)
	if err = tx.Apply(ctx, []ade.Device{adeDevice("SERIAL", "", "", "deleted", time.Now())}, time.Now()); err != nil {
		t.Fatal(err)
	}
	authenticated := make(chan signedReply, 1)
	go func() { authenticated <- runSignedCheckin(ctx, transport, adeAuthenticate(graph.f.channel)) }()
	waitForLockWaiters(ctx, t, graph, 1)
	committed := tx.Commit(ctx, adesync.Cursor{Value: "reenrol-sync", ObservedAt: time.Now()})
	reply := <-authenticated
	requireNoDeadlock(ctx, t, graph, before)
	if committed != nil {
		t.Fatal("assignment loss sync", committed)
	}
	if reply.err != nil {
		t.Fatal("re-enrolment Authenticate transport", reply.err)
	}
	// The sync committed first: it cleared the active bridge's bit, and the
	// Authenticate reads the lost assignment and is refused.
	if readTargetADE(ctx, t, graph, id) || channelADE(ctx, t, graph) {
		t.Fatal("the assignment loss left ade=true")
	}
	if states := bridgeStates(ctx, t, graph); states["active"] != 1 || states["reserved"] != 1 {
		t.Fatalf("re-enrolment after a lost assignment changed the bridges: %v", states)
	}
}

// AC2: a token import and an activation (TokenUpdate) run concurrently in
// both orders on the production paths.
func TestADETokenImportAgainstActivation(t *testing.T) {
	t.Parallel()
	// The activation holds the ADE credential lock and waits on the bridge row;
	// the import queues behind it, commits after the activation and must clear
	// the bit the activation projected.
	t.Run("activation-first", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph := newOwnedCheckinGraph(t)
		seeded := seedOwnedIssuedADE(t, graph)
		requireSignedStatus(ctx, t, graph.transport, adeAuthenticate(graph.f.channel), 200)
		importer := seeded.separateCustody(t, graph)
		before := databaseDeadlocks(ctx, t, graph)
		hold := holdBridge(ctx, t, graph, "authenticated")
		activated := make(chan signedReply, 1)
		go func() {
			activated <- runSignedCheckin(ctx, graph.transport, raceToken(t, graph.f.channel, "import-after"))
		}()
		waitForLockWaiters(ctx, t, graph, 1)
		probe, err := graph.f.h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var free bool
		err = probe.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(248159)`).Scan(&free)
		_ = probe.Rollback(ctx)
		if err != nil || free {
			t.Fatal("the waiting activation must hold the ADE credential lock", err)
		}
		imported := make(chan error, 1)
		go func() { _, err := importer.tryReimportWith(ctx, otherAccount, otherAccountOptions); imported <- err }()
		waitForLockWaitersOr(ctx, t, graph, 2, imported)
		if err := hold.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if reply := <-activated; reply.err != nil || reply.status != 200 {
			t.Fatalf("TokenUpdate reply=%+v", reply)
		}
		if err := <-imported; err != nil {
			t.Fatal("token import", err)
		}
		requireNoDeadlock(ctx, t, graph, before)
		if adeBridgeState(ctx, t, graph) != "active" {
			t.Fatal("activation precondition: the TokenUpdate must activate before the import")
		}
		if channelADE(ctx, t, graph) {
			t.Fatal("a token import committed after activation left ade=true")
		}
	})
	// The import holds the ADE credential locks; the activation queues behind
	// it and must refuse the replaced credential.
	t.Run("import-first", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph := newOwnedCheckinGraph(t)
		seeded := seedOwnedIssuedADE(t, graph)
		requireSignedStatus(ctx, t, graph.transport, adeAuthenticate(graph.f.channel), 200)
		importer := seeded.separateCustody(t, graph)
		before := databaseDeadlocks(ctx, t, graph)
		hold := holdTokenCustody(ctx, t, graph)
		imported := make(chan error, 1)
		go func() { _, err := importer.tryReimport(ctx); imported <- err }()
		waitForLockWaitersOr(ctx, t, graph, 1, imported)
		activated := make(chan signedReply, 1)
		go func() {
			activated <- runSignedCheckin(ctx, graph.transport, raceToken(t, graph.f.channel, "import-before"))
		}()
		waitForLockWaiters(ctx, t, graph, 2)
		if err := hold.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-imported; err != nil {
			t.Fatal("token import", err)
		}
		// The handler degrades a refused TokenUpdate to an empty 200.
		if reply := <-activated; reply.err != nil || reply.status != 200 {
			t.Fatalf("TokenUpdate reply=%+v", reply)
		}
		requireNoDeadlock(ctx, t, graph, before)
		if adeBridgeState(ctx, t, graph) != "authenticated" || channelADE(ctx, t, graph) {
			t.Fatal("activation under a concurrently replaced credential projected ade=true")
		}
	})
}

// beginRecorder records every transaction BEGIN a pool sends.
type beginRecorder struct {
	mu     sync.Mutex
	begins []string
}

func (r *beginRecorder) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if sql := strings.ToLower(strings.TrimSpace(data.SQL)); strings.HasPrefix(sql, "begin") {
		r.mu.Lock()
		r.begins = append(r.begins, sql)
		r.mu.Unlock()
	}
	return ctx
}

func (*beginRecorder) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// isolationPool is an application pool whose sessions default to another
// transaction isolation level, optionally traced.
func isolationPool(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, level string, tracer pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	config := graph.f.h.ApplicationPool().Config().Copy()
	config.ConnConfig.RuntimeParams["default_transaction_isolation"] = level
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var got string
	if err = pool.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&got); err != nil || got != level {
		t.Fatal("isolation pool default", got, err)
	}
	return pool
}

// AC3: an assignment receipt written after the writer waited on the
// sync-state lock behind an activation must clear the bit that activation
// projected. Its deferred clear sees that commit only under READ COMMITTED;
// with a snapshot taken before the wait it misses the bit. The sync page and
// Service.Assign completion cannot meet this order (a registered sync attempt
// or an unresolved intent makes activation refuse), so they are covered by
// the BEGIN check below.
func TestADEAssignmentReceiptClearPinsReadCommitted(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"repeatable read", "serializable"} {
		t.Run(level, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			seeded := seedOwnedIssuedADE(t, graph)
			if err := seeded.store.PutDefinedProfile(ctx, seeded.binding, "other-profile", adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Fixture other-profile"}); err != nil {
				t.Fatal(err)
			}
			requireSignedStatus(ctx, t, graph.transport, adeAuthenticate(graph.f.channel), 200)
			store, err := adesync.NewPostgresStore(isolationPool(ctx, t, graph, level, nil))
			if err != nil {
				t.Fatal(err)
			}
			hold := holdBridge(ctx, t, graph, "authenticated")
			activated := make(chan signedReply, 1)
			go func() {
				activated <- runSignedCheckin(ctx, graph.transport, raceToken(t, graph.f.channel, "pin-"+uuid.NewString()))
			}()
			waitForLockWaiters(ctx, t, graph, 1)
			written := make(chan error, 1)
			go func() {
				written <- store.SaveAssignment(ctx, seeded.binding, "other-profile", map[string]string{"SERIAL": "SUCCESS"}, 1)
			}()
			waitForLockWaitersOr(ctx, t, graph, 2, written)
			if err = hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if reply := <-activated; reply.err != nil || reply.status != 200 {
				t.Fatalf("TokenUpdate reply=%+v", reply)
			}
			if err = <-written; err != nil {
				var pg *pgconn.PgError
				if errors.As(err, &pg) {
					t.Fatal("assignment receipt writer", pg.Code, err)
				}
				t.Fatal("assignment receipt writer", err)
			}
			if adeBridgeState(ctx, t, graph) != "active" {
				t.Fatal("activation precondition: the TokenUpdate must activate before the receipt")
			}
			if channelADE(ctx, t, graph) {
				t.Fatal("a receipt for another profile committed after activation left ade=true")
			}
		})
	}
}

// AC3: every sync and assignment store transaction opens at READ COMMITTED
// explicitly, on a pool whose sessions default to SERIALIZABLE.
func TestADESyncStoreTransactionsPinReadCommitted(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	seeded := seedOwnedADEAssignment(t, graph, time.Now().Add(time.Hour))
	recorder := &beginRecorder{}
	store, err := adesync.NewPostgresStore(isolationPool(ctx, t, graph, "serializable", recorder))
	if err != nil {
		t.Fatal(err)
	}
	traced := *seeded
	traced.store = store
	traced.sync(ctx, t, true, []ade.Device{adeDevice("SERIAL", "owned-profile", "assigned", "", time.Time{})})
	traced.assign(ctx, t, "owned-profile", "SUCCESS")
	if err = store.SaveAssignment(ctx, traced.binding, "owned-profile", map[string]string{"SERIAL": "SUCCESS"}, 1); err != nil {
		t.Fatal(err)
	}
	recorder.mu.Lock()
	begins := append([]string(nil), recorder.begins...)
	recorder.mu.Unlock()
	// Sync registration and page, profile definition, assignment intent and
	// completion, and the observation-only receipt writer.
	if len(begins) < 6 {
		t.Fatalf("store transactions=%d, want at least 6: %q", len(begins), begins)
	}
	for _, begin := range begins {
		if begin != "begin isolation level read committed" {
			t.Fatalf("store transaction opened with %q, want explicit READ COMMITTED", begin)
		}
	}
}

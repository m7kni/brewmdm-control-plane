package checkin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// expireOwnedBridge moves the fixture channel's reserved bridge to the
// terminal expired state through the bridge ledger, as a passed pending
// deadline does.
func expireOwnedBridge(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) {
	t.Helper()
	expireOwnedBridgeFrom(ctx, t, graph, "reserved")
}

// expireOwnedBridgeFrom moves the fixture channel's bridge from a pending
// state (reserved or authenticated) to expired through the bridge ledger.
// The expired event keeps the bridge's signer and channel columns, as the
// projection guard requires.
func expireOwnedBridgeFrom(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, from string) {
	t.Helper()
	tx, err := graph.f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var challenge []byte
	var revision int64
	if err = tx.QueryRow(ctx, `SELECT challenge_sha256,revision FROM mdm_ade_enrolment_bridges WHERE claimed_udid=$1 AND state=$2 FOR UPDATE`, graph.f.channel, from).Scan(&challenge, &revision); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,reason,occurred_at) SELECT $1,$2+1,$2,'expired','expired',initial_certificate_sha256,current_certificate_sha256,device_channel_id,'deadline',updated_at FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, challenge, revision); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE mdm_ade_enrolment_bridges SET revision=revision+1,state='expired' WHERE challenge_sha256=$1`, challenge); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// requireNoLockWaitUntil fails if any backend of this database waits on a
// heavyweight lock before done delivers, and returns what done delivered.
func requireNoLockWaitUntil[T any](ctx context.Context, t *testing.T, graph *ownedCheckinGraph, what string, done <-chan T) T {
	t.Helper()
	for {
		select {
		case out := <-done:
			return out
		default:
		}
		var waiting bool
		if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			t.Fatalf("%s waited on a heavyweight lock before its refusal", what)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// waitForWaitingQuery waits until a backend of this database waits on a
// heavyweight lock while running a statement matching pattern (LIKE), or
// fails if ended delivers first.
func waitForWaitingQuery(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, pattern string, ended <-chan error) {
	t.Helper()
	for {
		select {
		case err := <-ended:
			t.Fatalf("watched operation ended before waiting on %s: %v", pattern, err)
		default:
		}
		var waiting bool
		if err := graph.f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database() AND a.query LIKE $1)`, pattern).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no backend waiting on %s: %v", pattern, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// AC2 (BMC-0340): a dead bridge's signer is refused by the core before it
// reads assignment or takes the ADE credential locks, so its check-in takes
// no sync-state fence and is refused while a sync holds the row.
func TestADEDeadBridgeRefusalDoesNotWaitOnSync(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	seedOwnedIssuedADE(t, graph)
	expireOwnedBridge(ctx, t, graph)
	sync, err := graph.f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sync.Rollback(context.Background()) }()
	if _, err = sync.Exec(ctx, `SELECT 1 FROM mdm_ade_sync_state WHERE server_id='owned-server' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan signedReply, 1)
	go func() { done <- runSignedCheckin(ctx, graph.transport, adeAuthenticate(graph.f.channel)) }()
	for {
		select {
		case reply := <-done:
			if reply.err != nil || reply.status == 200 {
				t.Fatalf("dead-bridge Authenticate was not refused: %+v", reply)
			}
			if state := adeBridgeState(ctx, t, graph); state != "expired" {
				t.Fatalf("dead-bridge refusal changed the bridge to %q", state)
			}
			return
		default:
		}
		var waiting bool
		if err = graph.f.h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			t.Fatal("a dead-bridge Authenticate waited on a lock held by a running sync before its refusal")
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// BMC-0340 follow-up: the TokenUpdate path takes
// the same dead-bridge exemption as Authenticate. A device whose bridge
// expired after its Authenticate sends a TokenUpdate while a sync holds the
// sync-state row: the check-in takes no fence, Activate refuses the expired
// bridge, and nothing of the TokenUpdate is kept.
func TestADEDeadBridgeTokenUpdateDoesNotWaitOnSync(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, adeAuthenticate(graph.f.channel), 200)
	if state := adeBridgeState(ctx, t, graph); state != "authenticated" {
		t.Fatalf("precondition: Authenticate left the bridge %q", state)
	}
	expireOwnedBridgeFrom(ctx, t, graph, "authenticated")
	tokenFacts := func() (int, int) {
		t.Helper()
		var enrolments, tokens int
		if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT count(*),count(token_hex) FROM mdm_enrolments WHERE device_channel_id=$1`, graph.f.channel).Scan(&enrolments, &tokens); err != nil {
			t.Fatal(err)
		}
		return enrolments, tokens
	}
	enrolments, tokens := tokenFacts()
	sync, err := graph.f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sync.Rollback(context.Background()) }()
	if _, err = sync.Exec(ctx, `SELECT 1 FROM mdm_ade_sync_state WHERE server_id='owned-server' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan signedReply, 1)
	go func() { done <- runSignedCheckin(ctx, graph.transport, raceToken(t, graph.f.channel, "dead-bridge")) }()
	reply := requireNoLockWaitUntil(ctx, t, graph, "a dead-bridge TokenUpdate", done)
	// The handler degrades a refused TokenUpdate to an empty 200.
	if reply.err != nil || reply.status != 200 || len(reply.body) != 0 {
		t.Fatalf("dead-bridge TokenUpdate reply=%+v", reply)
	}
	if state := adeBridgeState(ctx, t, graph); state != "expired" {
		t.Fatalf("dead-bridge TokenUpdate changed the bridge to %q", state)
	}
	if channelADE(ctx, t, graph) {
		t.Fatal("a dead-bridge TokenUpdate projected ade=true")
	}
	if e, k := tokenFacts(); e != enrolments || k != tokens {
		t.Fatalf("a refused dead-bridge TokenUpdate kept its writes: enrolments %d->%d, tokens %d->%d", enrolments, e, tokens, k)
	}
}

// A second channel shares the real service and credential state, but has its
// own signed identity and complete issued-bridge storage precondition. Native
// Authenticate/TokenUpdate producers, not fixture writes, establish eligibility.
func additionalOwnedADEChannel(t *testing.T, graph *ownedCheckinGraph, seeded *ownedADEAssignment, serial string) *ownedCheckinGraph {
	t.Helper()
	fixture := *graph.f
	fixture.channel = "owned-" + uuid.NewString()
	transport, cert := issuedSignerTransport(t, fixture.h, graph.server)
	fixture.cert = cert
	other := &ownedCheckinGraph{f: &fixture, service: graph.service, transport: transport, server: graph.server}
	seedOwnedIssuedBridgeForSerial(t, other, seeded, cert, serial)
	return other
}

// AC3 (BMC-0340): the token write re-locks the ADE enrolment rows NOWAIT. A
// row that joined the eligible set after the import's first (waiting) lock
// and is held by another transaction refuses the import as stale, the
// retryable outcome, rather than waiting (a possible cycle) or reporting
// custody unavailable.
func TestADETokenImportRefusesHeldEligibilityRowAsStale(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	graph := newOwnedCheckinGraph(t)
	seeded := seedOwnedADEAssignmentForSerials(t, graph, time.Now().Add(time.Hour), []string{"SERIAL", "SERIAL-PAUSE"})
	seedOwnedIssuedBridge(t, graph, seeded, graph.f.cert)
	id := authenticatePendingADEEnrolment(ctx, t, graph)
	pauseGraph := additionalOwnedADEChannel(t, graph, seeded, "SERIAL-PAUSE")
	requireSignedStatus(ctx, t, pauseGraph.transport, adeAuthenticate(pauseGraph.f.channel), 200)
	requireSignedStatus(ctx, t, pauseGraph.transport, raceToken(t, pauseGraph.f.channel, "clear-set-pause"), 200)
	pause, bit := readADEBit(ctx, t, pauseGraph)
	if !bit || adeBridgeState(ctx, t, pauseGraph) != "active" || readTargetADE(ctx, t, graph, id) {
		t.Fatal("precondition: only the independently produced pause enrolment must be active and ADE eligible")
	}
	importer := seeded.separateCustody(t, graph)
	migration := graph.f.h.MigrationPool()
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := migration.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	before, err := importer.custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A different authenticated organisation actually clears the active pause
	// row. Its real waiting prelock is before the credential prefix; a renewal
	// would correctly have an empty clear set and would not exercise this wait.
	paused := begin()
	if _, err = paused.Exec(ctx, `SELECT 1 FROM mdm_enrolments WHERE id=$1 FOR UPDATE`, pause); err != nil {
		t.Fatal(err)
	}
	imported := make(chan error, 1)
	go func() { _, err := importer.tryReimportWith(ctx, otherAccount, otherAccountOptions); imported <- err }()
	waitForWaitingQuery(ctx, t, graph, "%FROM mdm_enrolments enrolment%FOR NO KEY UPDATE OF enrolment%", imported)
	// Commit a real first TokenUpdate after the waiting statement's snapshot.
	// The producer's active bridge, provenance and current generation make this
	// newly eligible row part of the replacement's held-prefix recheck.
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "new-clear-set-row"), 200)
	if !readTargetADE(ctx, t, graph, id) || adeBridgeState(ctx, t, graph) != "active" {
		t.Fatal("native TokenUpdate did not commit the new ADE clear-set row")
	}
	holder := begin()
	if _, err = holder.Exec(ctx, `SELECT 1 FROM mdm_enrolments WHERE id=$1 FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	if err = paused.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Observe any actual wait behind the new row holder, rather than accepting
	// a later lock-timeout as proof of NOWAIT. The original context bounds this
	// observation; no runtime or test deadline is changed.
	holderPID := holder.Conn().PgConn().PID()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	waiting := true
	for waiting {
		select {
		case err = <-imported:
			waiting = false
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
			var blocked bool
			if queryErr := graph.f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1::int=ANY(pg_blocking_pids(pid)) AND query LIKE '%FROM mdm_enrolments enrolment%FOR NO KEY UPDATE OF enrolment%')`, holderPID).Scan(&blocked); queryErr != nil {
				t.Fatal(queryErr)
			}
			if blocked {
				if releaseErr := holder.Rollback(ctx); releaseErr != nil {
					t.Fatal(releaseErr)
				}
				result := <-imported
				t.Fatalf("token import waited on the newly eligible row behind its credential prefix (eventual result=%v)", result)
			}
		}
	}
	if !errors.Is(err, ade.ErrStaleImport) {
		t.Fatalf("token import against a held eligible enrolment row: err=%v, want ade.ErrStaleImport", err)
	}
	after, err := importer.custody.Coordinates(ctx)
	if err != nil || after != before {
		t.Fatalf("the stale refusal changed the token: %v -> %v (%v)", before, after, err)
	}
	if err = holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !readTargetADE(ctx, t, graph, id) || !readTargetADE(ctx, t, pauseGraph, pause) {
		t.Fatal("stale replacement changed either producer-owned eligibility projection")
	}
	// The refusal is retryable: once the row is free the same authenticated
	// replacement goes through and clears both eligible enrolments.
	if _, err = importer.tryReimportWith(ctx, otherAccount, otherAccountOptions); err != nil {
		t.Fatal("retried token import", err)
	}
	if readTargetADE(ctx, t, graph, id) || readTargetADE(ctx, t, pauseGraph, pause) {
		t.Fatal("successful replacement did not clear its actual eligible rows")
	}
}

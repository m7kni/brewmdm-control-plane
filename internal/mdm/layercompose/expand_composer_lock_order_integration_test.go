package layercompose

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// TestExpandAndComposerDoNotDeadlockOnHeadAndPriority races Worker.Expand
// against the layer composer for an enrolment whose live group claim names a
// group revision Expand has not yet expanded.
//
// Expand locks the group priority row (FOR ... SKIP LOCKED) and then upserts
// the dirty head of every affected enrolment. The composer locks the head
// FOR UPDATE and later locks the same priority row while verifying claims.
// SKIP LOCKED only protects Expand when the composer reaches the priority row
// first; this test pins the other interleaving. A third transaction holds the
// head of a lower-sorted enrolment, so Expand stops after its priority lock
// and before the composer's head. Every wait is observed through
// pg_blocking_pids, never a wall-clock sleep.
func TestExpandAndComposerDoNotDeadlockOnHeadAndPriority(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	first, second := layerEnrolment(t, h), layerEnrolment(t, h)
	// Expand upserts heads in ascending string order: the pinned head must
	// sort before the composed one.
	pinned, target := first, second
	if target.String() < pinned.String() {
		pinned, target = target, pinned
	}
	admin := layerSession(t, h, "admin")
	operator := layerSession(t, h, "operator")
	adminID := uuid.MustParse(admin.UserID)
	agent := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, target).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("expand lock order correlation"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
		t.Fatal(err)
	}

	// A static group whose revision 1 holds the target Mac's agent endpoint,
	// a priority, and one live group claim.
	service := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	definition := groups.DefinitionTx{ActorUserID: adminID, Name: "Expand lock order group", EndpointIDs: []string{agent.String()}}
	var group uuid.UUID
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		group, _, err = service.CreateTx(ctx, tx, definition, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	if _, err := a.SetGroupPriority(ctx, operator, group, 10, "expand-lock-order-priority-"+group.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "group policy", AbsentKeys: []string{"opaque/profile/com.example.expand-lock-order"}}, "expand-lock-order-claim-"+group.String()); err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{pinned, target} {
		if err := worker.EvaluateEnrolment(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	var targeting string
	var accepted int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT targeting,accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, target).Scan(&targeting, &accepted); err != nil {
		t.Fatal(err)
	}
	if targeting != "live" || accepted != 1 {
		t.Fatalf("live group composition not accepted: targeting=%s generation=%d", targeting, accepted)
	}

	// Revision 2 keeps the same member. Expand has not seen it, so the
	// priority row is due for expansion; the composer's live claim cites
	// revision 2 consistently. The target head is dirty and the pinned
	// enrolment has a queued trigger, so Expand upserts both heads.
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := service.ReviseTx(ctx, tx, group, definition)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_device_state SET dirty_seq=dirty_seq+1,updated_at=clock_timestamp() WHERE enrolment_id=$1`, target); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('enrolment',$1)`, pinned); err != nil {
		t.Fatal(err)
	}
	var dirtyBefore int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, target).Scan(&dirtyBefore); err != nil {
		t.Fatal(err)
	}

	// Barrier: hold the pinned head so Expand stops after its priority lock.
	blocker, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT 1 FROM mdm_layer_device_state WHERE enrolment_id=$1 FOR UPDATE`, pinned); err != nil {
		t.Fatal(err)
	}
	blockerPID := blocker.Conn().PgConn().PID()

	expandDone := make(chan error, 1)
	go func() { expandDone <- worker.Expand(ctx) }()
	expandPID := expandCycleAwaitWaiter(ctx, t, h, blockerPID, expandDone, "layer expansion")
	// Expand holds the priority row: a no-wait share lock on it must fail.
	if err := expandCycleProbeLocked(ctx, h, group); err != nil {
		t.Fatalf("expansion did not hold the group priority row while waiting on the pinned head: %v", err)
	}

	composerDone := make(chan error, 1)
	composerPID := make(chan uint32, 1)
	go func() {
		composerDone <- store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			composerPID <- tx.Conn().PgConn().PID()
			return worker.evaluateTx(ctx, tx, target, &compositionMetrics{})
		})
	}()
	var composer uint32
	select {
	case composer = <-composerPID:
	case err := <-composerDone:
		t.Fatalf("layer composer transaction did not start: %v", err)
	case <-ctx.Done():
		t.Fatal("layer composer transaction did not start")
	}
	// Either the composer now holds the target head and waits for the
	// priority row Expand holds (the cycle's first edge), or its priority
	// lock does not conflict with Expand's and it finishes on its own.
	composerFinished, composerErr := expandCycleAwaitBlockedOrDone(ctx, t, h, composer, expandPID, composerDone)
	t.Logf("composer finished before the barrier was released: %t", composerFinished)

	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	expandErr := expandCycleReceive(ctx, t, expandDone, "layer expansion")
	if !composerFinished {
		composerErr = expandCycleReceive(ctx, t, composerDone, "layer composer")
	}
	for name, err := range map[string]error{"expansion": expandErr, "composer": composerErr} {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.Code == "40P01" || pgErr.Code == "55P03") {
			t.Errorf("layer %s aborted with SQLSTATE %s on the head/priority cycle: %v", name, pgErr.Code, err)
		}
	}
	if expandErr != nil || composerErr != nil {
		t.Fatalf("concurrent expansion and composition failed: expansion=%v composer=%v", expandErr, composerErr)
	}
	var lastExpanded, evaluated, dirty int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_expanded_revision FROM mdm_layer_group_priorities WHERE group_id=$1`, group).Scan(&lastExpanded); err != nil || lastExpanded != 2 {
		t.Fatalf("expansion did not record revision 2: last_expanded_revision=%d err=%v", lastExpanded, err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT targeting,evaluated_seq,dirty_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, target).Scan(&targeting, &evaluated, &dirty); err != nil {
		t.Fatal(err)
	}
	// The composer evaluated the dirty mark it found, and committed first, so
	// Expand's single later dirty mark is still pending for the next tick.
	if targeting != "live" || evaluated != dirtyBefore || dirty != evaluated+1 {
		t.Fatalf("composition or the later dirty mark was lost: targeting=%s dirty_before=%d evaluated=%d dirty=%d", targeting, dirtyBefore, evaluated, dirty)
	}
}

// TestClaimFenceStillExcludesGroupPriorityWriter keeps the composer's C6
// fence honest after its priority lock moved to FOR KEY SHARE: while a
// composer transaction holds a verified group claim, SetGroupPriority must
// wait for it rather than commit a new priority under the composition. The
// writer takes the group row before the priority row, so the fence's group
// FOR SHARE stops it first; the priority FOR KEY SHARE still conflicts with
// the writer's explicit FOR UPDATE behind it.
func TestClaimFenceStillExcludesGroupPriorityWriter(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := layerSession(t, h, "admin")
	operator := layerSession(t, h, "operator")
	service := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	var group uuid.UUID
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		group, _, err = service.CreateTx(ctx, tx, groups.DefinitionTx{ActorUserID: uuid.MustParse(admin.UserID), Name: "Fence group"}, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	priority, err := a.SetGroupPriority(ctx, operator, group, 10, "fence-priority-1-"+group.String())
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "fence policy", AbsentKeys: []string{"opaque/profile/com.example.fence"}}, "fence-claim-"+group.String())
	if err != nil {
		t.Fatal(err)
	}
	groupRevision := int64(1)
	claim := layerClaim{id: assignment.AssignmentID, revision: assignment.Revision, selector: "group", selectorID: group, selectorRevision: &groupRevision, priority: &priority.Priority, priorityRevision: &priority.PriorityRevision}

	fence, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fence.Rollback(context.Background()) }()
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.lockAndVerifyClaims(ctx, fence, []layerClaim{claim}); err != nil {
		t.Fatal(err)
	}
	writerDone := make(chan error, 1)
	go func() {
		_, err := a.SetGroupPriority(ctx, operator, group, 20, "fence-priority-2-"+group.String())
		writerDone <- err
	}()
	// A writer that commits under the fence fails here with its own result.
	expandCycleAwaitWaiter(ctx, t, h, fence.Conn().PgConn().PID(), writerDone, "group priority writer")
	if err := fence.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := expandCycleReceive(ctx, t, writerDone, "group priority writer"); err != nil {
		t.Fatalf("group priority writer failed after the fence released: %v", err)
	}
}

// TestGroupPriorityWriterWaitsOnKeySharePriorityLock pins the writer half of
// the claim fence on its own: a transaction holding only the composer's
// priority-row FOR KEY SHARE must block SetGroupPriority. The writer's plain
// UPDATE takes FOR NO KEY UPDATE, which KEY SHARE does not exclude, so only
// its explicit priority-row FOR UPDATE makes it wait.
func TestGroupPriorityWriterWaitsOnKeySharePriorityLock(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := layerSession(t, h, "admin")
	operator := layerSession(t, h, "operator")
	service := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	var group uuid.UUID
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		group, _, err = service.CreateTx(ctx, tx, groups.DefinitionTx{ActorUserID: uuid.MustParse(admin.UserID), Name: "Key share group"}, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	if _, err := a.SetGroupPriority(ctx, operator, group, 10, "key-share-priority-1-"+group.String()); err != nil {
		t.Fatal(err)
	}
	holder, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM mdm_layer_group_priorities WHERE group_id=$1 FOR KEY SHARE`, group); err != nil {
		t.Fatal(err)
	}
	holderPID := holder.Conn().PgConn().PID()
	writerDone := make(chan error, 1)
	go func() {
		_, err := a.SetGroupPriority(ctx, operator, group, 20, "key-share-priority-2-"+group.String())
		writerDone <- err
	}()
	// A writer that commits under the KEY SHARE lock fails here.
	expandCycleAwaitWaiter(ctx, t, h, holderPID, writerDone, "group priority writer")
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := expandCycleReceive(ctx, t, writerDone, "group priority writer"); err != nil {
		t.Fatalf("group priority writer failed after the KEY SHARE holder released: %v", err)
	}
	var priority int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT priority FROM mdm_layer_group_priorities WHERE group_id=$1`, group).Scan(&priority); err != nil || priority != 20 {
		t.Fatalf("priority after release=%d err=%v", priority, err)
	}
}

// expandCycleProbeLocked returns nil when another transaction holds a lock on
// the group priority row that conflicts with FOR SHARE.
func expandCycleProbeLocked(ctx context.Context, h *testdb.Harness, group uuid.UUID) error {
	probe, err := h.AdminPool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = probe.Rollback(context.Background()) }()
	_, err = probe.Exec(ctx, `SELECT 1 FROM mdm_layer_group_priorities WHERE group_id=$1 FOR SHARE NOWAIT`, group)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("priority row was not locked")
}

// expandCycleAwaitWaiter returns the backend that waits on a heavyweight lock
// held by holder. A worker that finishes first fails the test.
func expandCycleAwaitWaiter(ctx context.Context, t *testing.T, h *testdb.Harness, holder uint32, done <-chan error, name string) uint32 {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiter uint32
		err := h.AdminPool().QueryRow(ctx, `SELECT pid FROM pg_stat_activity WHERE pid<>$1::int AND $1::int = ANY(pg_blocking_pids(pid)) ORDER BY pid LIMIT 1`, int64(holder)).Scan(&waiter)
		if err == nil {
			return waiter
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("observe waiters of backend %d: %v", holder, err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s did not block on backend %d before the deadline", name, holder)
		case err := <-done:
			t.Fatalf("%s finished before it blocked on backend %d: err=%v", name, holder, err)
		case <-ticker.C:
		}
	}
}

// expandCycleAwaitBlockedOrDone returns once backend waiter is blocked on a
// lock held by backend holder, or once the waiter's transaction finishes
// (finished=true with its error).
func expandCycleAwaitBlockedOrDone(ctx context.Context, t *testing.T, h *testdb.Harness, waiter, holder uint32, done <-chan error) (bool, error) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT $2::int = ANY(pg_blocking_pids($1::int))`, int64(waiter), int64(holder)).Scan(&blocked); err != nil {
			t.Fatalf("observe lock wait of backend %d: %v", waiter, err)
		}
		if blocked {
			return false, nil
		}
		select {
		case <-ctx.Done():
			t.Fatalf("backend %d neither blocked on backend %d nor finished before the deadline", waiter, holder)
		case err := <-done:
			return true, err
		case <-ticker.C:
		}
	}
}

func expandCycleReceive(ctx context.Context, t *testing.T, done <-chan error, name string) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		t.Fatalf("%s did not finish before the deadline", name)
		return nil
	}
}

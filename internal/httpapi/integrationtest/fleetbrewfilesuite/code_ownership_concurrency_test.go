package fleetbrewfilesuite

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// Apply must hold the domain lock through noop adoption. Both a suspension and
// browser writer arriving in parallel must observe that committed ownership.
func TestCodeOwnershipParallelAdoptionSuspensionAndBrowserSerialize(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	id := f.consoleGroup("Parallel")
	suspensionOwner := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Owner)
	browserOwner := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Owner)
	key := "imported-staticgroup-" + id
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"StaticGroup", key, staticSpec("Parallel")})
	plan := f.planOf(bundle)
	request := fleetconfig.ApplyRequest{Bundle: bundle, PlanDigest: plan.PlanDigest, BundleDigest: plan.BundleDigest, SourceRevision: plan.SourceRevision, ExpiresAt: plan.ExpiresAt}
	adoptionLock := &ownershipLockObservation{statement: `SELECT count(*) FROM (SELECT id FROM device_groups ORDER BY id LIMIT $1 FOR UPDATE) locked`}
	suspensionLock := &ownershipLockObservation{statement: `SELECT id FROM device_groups WHERE id=$1 FOR UPDATE`, group: uuid.MustParse(id)}
	browserLock := &ownershipLockObservation{statement: `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`}
	barrier := newApplyQueryBarrier(func(query string) bool { return query == adoptionLock.statement }, true)
	config := f.h.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = ownershipLockTracer{barrier}
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := tracedApplyService(t, f, pool)
	browserGroups := groups.NewService(pool, groups.Limits{PageItems: 2, CursorUTF8Bytes: 128, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 128, MaximumTargets: 2})
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	released := false
	defer func() {
		if !released {
			close(barrier.release)
		}
	}()
	applied := make(chan error, 1)
	go func() {
		_, err := service.Apply(adoptionLock.observe(ctx), f.apply.Secret, "ownership-parallel-01", request)
		applied <- err
	}()
	waitApplyBarrier(ctx, t, barrier)
	adopter := adoptionLock.pid.Load()
	if adopter == 0 {
		t.Fatal("adoption barrier did not identify its backend")
	}
	suspended := make(chan error, 1)
	go func() {
		_, err := codeownership.NewService(pool).Suspend(suspensionLock.observe(ctx), codeownership.SuspendInput{UserID: suspensionOwner.UserID, SessionID: suspensionOwner.ID, Class: "group", ResourceID: id, Reason: "Parallel correction"})
		suspended <- err
	}()
	type browserOutcome struct {
		result groups.MutationResult
		err    error
	}
	browser := make(chan browserOutcome, 1)
	go func() {
		result, err := browserGroups.Revise(browserLock.observe(ctx), groups.ReviseInput{UserID: browserOwner.UserID, SessionID: browserOwner.ID, GroupID: id, Name: "Parallel edit", EndpointIDs: []string{}, IdempotencyDigest: digestOf("parallel browser"), RequestFingerprint: digestOf("parallel browser request")})
		browser <- browserOutcome{result, err}
	}()
	// Both callers must wait directly for the paused adoption. Suspension
	// locks the group row; browser revise must wait earlier, on the lease.
	for {
		var suspensionWaiting, browserWaiting bool
		suspender, reviser := suspensionLock.pid.Load(), browserLock.pid.Load()
		if suspender != 0 && reviser != 0 {
			if err := f.h.AdminPool().QueryRow(ctx, `SELECT
				EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND query=$2 AND wait_event_type='Lock' AND $5=ANY(pg_blocking_pids(pid))),
				EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid=$3 AND query=$4 AND wait_event_type='Lock' AND $5=ANY(pg_blocking_pids(pid)))`,
				suspender, suspensionLock.statement, reviser, browserLock.statement, adopter).Scan(&suspensionWaiting, &browserWaiting); err != nil {
				t.Fatal(err)
			}
		}
		if suspensionWaiting && browserWaiting {
			break
		}
		select {
		case err := <-suspended:
			t.Fatalf("suspension bypassed adoption lock: %v", err)
		case out := <-browser:
			t.Fatalf("browser bypassed adoption lock: %v", out.err)
		case <-ctx.Done():
			t.Fatalf("adoption did not block both contenders: suspension group row=%t, browser lease=%t: %v", suspensionWaiting, browserWaiting, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	close(barrier.release)
	released = true
	if err := <-applied; err != nil {
		t.Fatal("adoption: ", err)
	}
	if err := <-suspended; err != nil {
		t.Fatal("suspension: ", err)
	}
	out := <-browser
	var conflict *codeownership.Conflict
	if out.err == nil {
		if out.result.Group.Ownership == nil || out.result.Group.Ownership.State != "suspended" {
			t.Fatalf("browser wrote without committed suspension: %+v", out.result.Group.Ownership)
		}
	} else if !errors.As(out.err, &conflict) {
		t.Fatal("unexpected browser failure: ", out.err)
	}
	var audits int
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM fleet_config_ownership_suspensions WHERE resource_key=$1 AND reason='Parallel correction'`, key).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("atomic suspension audits=%d %v", audits, err)
	}
	read, err := f.groups.Read(ctx, f.owner.UserID, f.owner.ID, id)
	if err != nil || read.Group.Ownership == nil || read.Group.Ownership.State != "suspended" {
		t.Fatalf("final state: %+v %v", read.Group.Ownership, err)
	}
	if barrier.deadlocks.Load() != 0 {
		t.Fatal("ownership lock inversion")
	}
}

type ownershipLockObservation struct {
	statement string
	group     uuid.UUID
	pid       atomic.Uint32
}

type ownershipLockObservationKey struct{}

func (observation *ownershipLockObservation) observe(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownershipLockObservationKey{}, observation)
}

// Record the backend for the exact call and lock statement, including the
// group argument for suspension. The tracer does not infer that it blocked;
// the observer connection checks the PostgreSQL wait graph while apply pauses.
type ownershipLockTracer struct{ *applyQueryBarrier }

func (tracer ownershipLockTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if observation, ok := ctx.Value(ownershipLockObservationKey{}).(*ownershipLockObservation); ok && data.SQL == observation.statement {
		if observation.group == uuid.Nil || (len(data.Args) == 1 && data.Args[0] == observation.group) {
			observation.pid.CompareAndSwap(0, conn.PgConn().PID())
		}
	}
	return tracer.applyQueryBarrier.TraceQueryStart(ctx, conn, data)
}

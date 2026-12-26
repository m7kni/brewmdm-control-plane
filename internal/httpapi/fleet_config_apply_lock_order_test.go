package httpapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"net/http/httptest"
)

// The tracer pauses actual database transport at an observable transaction
// boundary. It supplies no rows or collaborators and records real deadlock SQLSTATEs.
type applyQueryBarrier struct {
	match     func(string) bool
	after     bool
	once      sync.Once
	reached   chan struct{}
	release   chan struct{}
	deadlocks atomic.Int32
}

func newApplyQueryBarrier(match func(string) bool, after bool) *applyQueryBarrier {
	return &applyQueryBarrier{match: match, after: after, reached: make(chan struct{}), release: make(chan struct{}, 1)}
}
func (b *applyQueryBarrier) pause(ctx context.Context) {
	b.once.Do(func() {
		close(b.reached)
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	})
}

type applyQueryKey struct{}

func (b *applyQueryBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if b.match(data.SQL) {
		if b.after {
			return context.WithValue(ctx, applyQueryKey{}, true)
		}
		b.pause(ctx)
	}
	return ctx
}
func (b *applyQueryBarrier) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "40P01" {
		b.deadlocks.Add(1)
	}
	if b.after && ctx.Value(applyQueryKey{}) == true {
		b.pause(ctx)
	}
}
func tracedApplyPool(t *testing.T, f *fleetApplyFixture, b *applyQueryBarrier) *pgxpool.Pool {
	t.Helper()
	config := f.h.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = b
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}
func tracedApplyService(t *testing.T, f *fleetApplyFixture, pool *pgxpool.Pool) *fleetconfig.ApplyService {
	t.Helper()
	service, err := fleetconfig.NewApplyService(pool, fleetconfig.Limits{MaximumTargets: 100}, f.tokens, f.groups, f.brews, f.policy, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	return service
}
func tracedBrewfileService(t *testing.T, pool *pgxpool.Pool) *brewfile.Service {
	t.Helper()
	material := sha256.Sum256([]byte("fleet apply test policy wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	return brewfile.NewService(pool, policy.NewService(pool, keys, audit.NewPostgresAppender()))
}
func waitApplyBarrier(ctx context.Context, t *testing.T, b *applyQueryBarrier) {
	t.Helper()
	select {
	case <-b.reached:
	case <-ctx.Done():
		t.Fatal("database barrier not reached: ", ctx.Err())
	}
}
func scopedConsoleBrewfile(t *testing.T, f *fleetApplyFixture, group, name string) string {
	t.Helper()
	set, err := f.brews.Create(f.ctx, f.owner, brewfile.CreateInput{Name: name, Source: "brew \"git\"\n", TargetGroup: &brewfile.TargetGroup{GroupID: group, Revision: 1, Priority: 20}})
	if err != nil {
		t.Fatal(err)
	}
	return set.ID
}
func activateBrewfile(ctx context.Context, service *brewfile.Service, f *fleetApplyFixture, id string) error {
	_, err := service.Activate(ctx, f.owner, brewfile.ActivateInput{ID: id, IdempotencyDigest: endpoint.IdempotencyDigest(digestOf("scoped console race")), RequestFingerprint: endpoint.RequestFingerprint(digestOf("scoped console race fingerprint"))})
	return err
}

func TestFleetApplyTwoOwnerScopedActivationHasNoLockInversion(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	group := f.consoleGroup("Scoped group")
	id := scopedConsoleBrewfile(t, f, group, "Scoped console tools")
	secondOwner := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Owner)
	token := f.mint(secondOwner, apitoken.FleetConfigApply)
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "imported-brewfile-" + id, nil})
	plan := f.planOf(bundle)
	request := fleetconfig.ApplyRequest{Bundle: bundle, PlanDigest: plan.PlanDigest, BundleDigest: plan.BundleDigest, SourceRevision: plan.SourceRevision, ExpiresAt: plan.ExpiresAt}
	// Pause after activation has its domain locks, before signed scoped publication.
	barrier := newApplyQueryBarrier(func(query string) bool {
		return strings.Contains(query, "brewmdm.policy_state/v1") || (strings.Contains(query, "FROM policy_state") && strings.Contains(query, "FOR UPDATE"))
	}, false)
	pool := tracedApplyPool(t, f, barrier)
	console := tracedBrewfileService(t, pool)
	apply := tracedApplyService(t, f, pool)
	ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
	defer cancel()
	defer close(barrier.release)
	activated := make(chan error, 1)
	go func() { activated <- activateBrewfile(ctx, console, f, id) }()
	waitApplyBarrier(ctx, t, barrier)
	applied := make(chan error, 1)
	go func() { _, err := apply.Apply(ctx, token.Secret, "two-owner-scoped-01", request); applied <- err }()
	// With the original inversion apply owns the group and waits for Brewfile;
	// with ordered locks it waits for the group. Both schedules are real SQL.
	for {
		var waiting int
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT count(*) FROM (SELECT id FROM %'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-applied:
			t.Fatalf("apply completed before contention: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	barrier.release <- struct{}{}
	select {
	case err := <-activated:
		if err != nil {
			t.Fatalf("scoped console activation failed during two-Owner apply race: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var applyErr error
	select {
	case applyErr = <-applied:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if barrier.deadlocks.Load() != 0 {
		t.Fatalf("real database deadlocks=%d", barrier.deadlocks.Load())
	}
	var failure fleetconfig.Error
	if !errors.As(applyErr, &failure) || (failure.Code != "apply-conflict" && failure.Code != "resource-in-use" && failure.Code != "stale-plan") {
		t.Fatalf("concurrent delete=%v", applyErr)
	}
	var compiled, scoped, baselines, receipts int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT b.compiled_policy_revision,(SELECT count(*) FROM policy_scoped_activations a WHERE a.baseline_revision=b.compiled_policy_revision),(SELECT count(*) FROM policy_baselines),(SELECT count(*) FROM fleet_config_apply_receipts) FROM brewfiles b WHERE id=$1`, id).Scan(&compiled, &scoped, &baselines, &receipts); err != nil || compiled <= 0 || scoped != 1 || baselines != 1 || receipts != 0 {
		t.Fatalf("ownership compiled=%d scoped=%d baselines=%d receipts=%d error=%v", compiled, scoped, baselines, receipts, err)
	}
}

func TestFleetApplyRevalidatesAuthorityAfterAdmissionForDeleteOnly(t *testing.T) {
	// Keep the full before-state read inside the deliberate pause, but
	// isolate it from other schema-wide scans on this same postmaster.
	for _, change := range []string{"revocation", "demotion"} {
		t.Run(change, func(t *testing.T) {
			f := newFleetApplyFixture(t)
			group := f.consoleGroup("Delete only")
			bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"StaticGroup", "imported-staticgroup-" + group, nil})
			plan := f.planOf(bundle)
			request := fleetconfig.ApplyRequest{Bundle: bundle, PlanDigest: plan.PlanDigest, BundleDigest: plan.BundleDigest, SourceRevision: plan.SourceRevision, ExpiresAt: plan.ExpiresAt}
			barrier := newApplyQueryBarrier(func(query string) bool { return strings.Contains(query, "pg_try_advisory_xact_lock") }, false)
			pool := tracedApplyPool(t, f, barrier)
			apply := tracedApplyService(t, f, pool)
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			defer close(barrier.release)
			done := make(chan error, 1)
			go func() { _, err := apply.Apply(ctx, f.apply.Secret, "authority-delete-001", request); done <- err }()
			waitApplyBarrier(ctx, t, barrier)
			// Admission is now committed but no business snapshot has been read.
			var used bool
			if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT last_used_at IS NOT NULL FROM api_tokens WHERE id=$1`, f.apply.Token.ID).Scan(&used); err != nil || !used {
				t.Fatalf("admission used=%v error=%v", used, err)
			}
			var err error
			if change == "revocation" {
				err = f.tokens.Revoke(ctx, f.owner, f.apply.Token.ID)
			} else {
				_, err = f.h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, f.owner.UserID)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := f.witness("")
			barrier.release <- struct{}{}
			var applyErr error
			select {
			case applyErr = <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if applyErr == nil {
				t.Fatalf("delete-only apply committed after %s between admission and business transaction", change)
			}
			response := httptest.NewRecorder()
			writeFleetApplyFailure(response, applyErr)
			want := 401
			if change == "demotion" {
				want = 403
			}
			if response.Code != want {
				t.Fatalf("%s between admission and apply=%d %s", change, response.Code, response.Body.String())
			}
			if after := f.witness(""); after != before {
				t.Fatal("refused delete-only apply left domain mutations or receipts")
			}
			var remaining, receipts, baselines int
			// The deadline bounds the raced apply. It has returned, so this read
			// does not share what is left of it.
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM device_groups WHERE id=$1),(SELECT count(*) FROM fleet_config_apply_receipts),(SELECT count(*) FROM policy_baselines)`, group).Scan(&remaining, &receipts, &baselines); err != nil || remaining != 1 || receipts != 0 || baselines != 0 {
				t.Fatalf("remaining=%d receipts=%d policies=%d error=%v", remaining, receipts, baselines, err)
			}
		})
	}
}

func TestFleetApplyConsoleActivationRevalidatesUnlockedSelector(t *testing.T) {
	// Keep the full before-state read inside the deliberate pause, but
	// isolate it from other schema-wide scans on this same postmaster.
	f := newFleetApplyFixture(t)
	firstGroup := f.consoleGroup("First selector")
	secondGroup := f.consoleGroup("Second selector")
	id := scopedConsoleBrewfile(t, f, firstGroup, "Moving selector")
	scopedConsoleBrewfile(t, f, secondGroup, "Second group priority")
	// Pause after the first real selector read, before any domain row lock.
	barrier := newApplyQueryBarrier(func(query string) bool {
		return strings.HasPrefix(query, "SELECT id,name,source,") && strings.Contains(query, "FROM brewfiles WHERE id=$1")
	}, true)
	pool := tracedApplyPool(t, f, barrier)
	console := tracedBrewfileService(t, pool)
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	defer close(barrier.release)
	activated := make(chan error, 1)
	go func() { activated <- activateBrewfile(ctx, console, f, id) }()
	waitApplyBarrier(ctx, t, barrier)
	if _, err := f.h.ApplicationPool().Exec(ctx, `UPDATE brewfiles SET target_group_id=$2 WHERE id=$1`, id, secondGroup); err != nil {
		t.Fatal(err)
	}
	before := f.witness("")
	barrier.release <- struct{}{}
	select {
	case err := <-activated:
		if !errors.Is(err, policy.ErrActivationConflict) {
			t.Fatalf("changed selector activation=%v, want conflict", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if after := f.witness(""); after != before {
		t.Fatal("selector conflict left publication, compiled revision or receipt")
	}
	var compiled *int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT compiled_policy_revision FROM brewfiles WHERE id=$1`, id).Scan(&compiled); err != nil || compiled != nil {
		t.Fatalf("compiled=%v error=%v", compiled, err)
	}
}

// The traced query may have left pause on cancellation while the test was
// still reading its before-state. Releasing it must never strand the test.
func TestFleetApplyBarrierReleaseAfterCancellation(t *testing.T) {
	barrier := newApplyQueryBarrier(nil, false)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	barrier.pause(ctx)
	select {
	case barrier.release <- struct{}{}:
	default:
		t.Fatal("barrier release blocked after the query was cancelled")
	}
}

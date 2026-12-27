package inventory

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestErasureAndChangedInventoryShareRollupSnapshotOrder(t *testing.T) {
	t.Parallel()
	harness := startAdoptionInventorySchema(t)
	setup := t.Context()
	pool := harness.ApplicationPool()
	appender := audit.NewPostgresAppender()
	service := NewService(pool, appender)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	shared := rollupPackage{kind: rollupFormula, tap: coreTap, token: "shared-fixture", version: "1", transitive: true}
	retired := shared
	retired.transitive, retired.outdated = false, true
	seed := func(pkg rollupPackage) endpoint.SessionTokenDigest {
		t.Helper()
		token := endpoint.SessionTokenDigest(seedAdoptionInventoryAuthority(setup, t, harness, at.Add(-time.Minute)))
		if result, err := service.Accept(setup, token, rollupSnapshot(t, at, pkg)); err != nil || result.Status() != "committed" {
			t.Fatalf("seed inventory: status=%s, err=%v", result.Status(), err)
		}
		return token
	}
	targetToken := seed(retired)
	var target, survivor uuid.UUID
	var targetName string
	if err := pool.QueryRow(setup, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp()
		WHERE id=(SELECT device_id FROM device_sessions WHERE token_digest=$1) RETURNING id,name`, targetToken).Scan(&target, &targetName); err != nil {
		t.Fatalf("retire synthetic erasure target: %v", err)
	}
	survivorToken := seed(shared)
	if err := pool.QueryRow(setup, `SELECT device_id FROM device_sessions WHERE token_digest=$1`, survivorToken).Scan(&survivor); err != nil {
		t.Fatal(err)
	}
	actor := seedRollupErasureOwner(t, harness)
	shared.version = "2"
	changed := rollupSnapshot(t, at.Add(time.Minute), shared)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	paused := make(chan uint32, 1)
	release := make(chan struct{})
	eraser := device.NewErasureService(pool, pausedRollupErasureAudit{appender, paused, release})
	eraseDone := make(chan error, 1)
	workers.Go(func() {
		_, err := eraser.Erase(ctx, device.ErasureRequest{
			UserID: actor.UserID, SessionID: actor.ID, DeviceID: target.String(), ConfirmDeviceName: targetName,
		})
		eraseDone <- err
	})
	var eraserPID uint32
	select {
	case eraserPID = <-paused:
	case err := <-eraseDone:
		t.Fatalf("erasure did not reach its uncommitted audit boundary: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	type acceptance struct {
		result Result
		err    error
	}
	ingestDone := make(chan acceptance, 1)
	workers.Go(func() {
		result, err := service.Accept(ctx, survivorToken, changed)
		ingestDone <- acceptance{result, err}
	})
	// If the shared lock is missing, ingest takes the second path: its
	// absolute aggregate statement starts before erasure commits and waits
	// to overwrite the live row using that stale snapshot. Wait for either
	// path so the missing-lock replay still reaches final readback.
	var waitEvent string
	for {
		err := harness.AdminPool().QueryRow(ctx, `SELECT wait_event FROM pg_stat_activity
			WHERE datname=current_database() AND $1::integer=ANY(pg_blocking_pids(pid)) AND wait_event_type='Lock'
			  AND (wait_event='advisory' OR query LIKE '%name: RecomputeChangedInventoryPackageRollups%')`, eraserPID).Scan(&waitEvent)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("observe blocked inventory writer: %v", err)
		}
		select {
		case got := <-ingestDone:
			t.Fatalf("inventory finished before erasure committed: status=%s, err=%v", got.result.Status(), got.err)
		case <-ctx.Done():
			t.Fatalf("inventory never waited behind erasure: %v", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	close(release)
	select {
	case err := <-eraseDone:
		if err != nil {
			t.Fatalf("commit erasure: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var got acceptance
	select {
	case got = <-ingestDone:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if got.err != nil || got.result.Status() != "committed" || !got.result.Receipt().PackagesChanged() {
		t.Fatalf("commit changed inventory: status=%s, err=%v", got.result.Status(), got.err)
	}
	if waitEvent != "advisory" {
		t.Errorf("changed inventory waited at %s, not before taking its aggregate snapshot", waitEvent)
	}

	reader := packagerollup.NewService(pool, 20)
	page, err := reader.List(ctx, actor, "formula", "", "", false, false, false)
	if err != nil || page.Truncated || len(page.Items) != 1 {
		t.Fatalf("read live counts after both commits: %+v, err=%v", page, err)
	}
	item := page.Items[0]
	if item.Identity != "homebrew/core/shared-fixture" || item.DevicesInstalled != 1 || item.OutdatedDevices != 0 ||
		item.Installation != packagerollup.InstallationTransitive || !item.AsOf.Equal(got.result.Receipt().AcceptedAt()) {
		t.Errorf("live counts after both commits: %+v, want 1 installed, 0 outdated, transitive and the new surviving observation", item)
	}
	detail, err := reader.Read(ctx, actor, "formula", "homebrew/core/shared-fixture", false)
	if err != nil || detail.Truncated || len(detail.Devices) != 1 || detail.Devices[0].DeviceID != survivor.String() ||
		!slices.Equal(detail.Devices[0].InstalledVersions, []string{"2"}) {
		t.Fatalf("read package detail after both commits: %+v, err=%v; want only the surviving version 2", detail, err)
	}
}

// Pause the real erasure after its data work and before commit. The normal
// appender still records the same event in the same transaction.
type pausedRollupErasureAudit struct {
	appender audit.Appender
	paused   chan<- uint32
	release  <-chan struct{}
}

func (a pausedRollupErasureAudit) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	pgTx, ok := tx.(pgx.Tx)
	if !ok {
		return errors.New("expected Postgres erasure transaction")
	}
	a.paused <- pgTx.Conn().PgConn().PID()
	select {
	case <-a.release:
		return a.appender.Append(ctx, tx, entry)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func seedRollupErasureOwner(t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	ctx := t.Context()
	pool := harness.ApplicationPool()
	user := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	identity := testdb.SeedActiveOIDCIdentity(ctx, t, harness, user)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE oidc_connections SET trust_digest=sha256('trust')`); err != nil {
		t.Fatal(err)
	}
	var actor auth.Session
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, user, identity, rand.Reader)
		if err != nil {
			return err
		}
		actor = minted.Session
		session := uuid.MustParse(actor.ID)
		generation, now, err := auth.LockLiveIdentityProviderSessionTx(ctx, tx, user, session, identity)
		if err != nil {
			return err
		}
		return auth.RecordIdentityProviderStepUpTx(ctx, tx, user, session, identity, generation, now)
	}); err != nil {
		t.Fatalf("seed stepped-up synthetic Owner: %v", err)
	}
	return actor
}

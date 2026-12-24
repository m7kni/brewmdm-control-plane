package endpoint_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
)

func TestDeviceErasureRetriesRetiredRowContention(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	owner, _ := seedFirstOIDCHTTPActor(t, fixture, "owner")
	if err := store.WithTx(t.Context(), pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		generation, now, err := auth.LockLiveIdentityProviderSessionTx(t.Context(), tx, owner.userID, owner.sessionID, owner.identityID)
		if err != nil {
			return err
		}
		return auth.RecordIdentityProviderStepUpTx(t.Context(), tx, owner.userID, owner.sessionID, owner.identityID, generation, now)
	}); err != nil {
		t.Fatalf("record synthetic in-place step-up: %v", err)
	}

	const name = "Synthetic contended retired endpoint"
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	target, survivor := uuid.New(), uuid.New()
	seedErasureRollupInventory(t, fixture, owner.userID, survivor, "Synthetic survivor", at, false, "contended-fixture")
	seedErasureRollupInventory(t, fixture, owner.userID, target, name, at.Add(time.Minute), true, "contended-fixture")
	if err := inventorydb.New(pool).RebuildInventoryPackageRollups(t.Context()); err != nil {
		t.Fatal(err)
	}

	trace := &retiredErasureTrace{}
	config := pool.Config()
	config.ConnConfig.Tracer = trace
	// Cap the old blocking query on the negative replay. A lock timeout is a
	// failure of this fixture, not evidence of a prompt NOWAIT refusal.
	config.ConnConfig.RuntimeParams["lock_timeout"] = "250ms"
	erasurePool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(erasurePool.Close)
	eraser := device.NewErasureService(erasurePool, audit.NewPostgresAppender())
	request := device.ErasureRequest{UserID: owner.userID.String(), SessionID: owner.sessionID.String(), DeviceID: target.String(), ConfirmDeviceName: name}

	state := func(t *testing.T, erased bool) {
		t.Helper()
		var targetPresent, survivorPresent bool
		var source, installed, outdated, audits int
		var installation string
		if err := pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM managed_endpoints WHERE id=$1),
			EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages WHERE device_id=$2 AND token='contended-fixture'),
			(SELECT count(*) FROM device_homebrew_inventory_current_packages WHERE token='contended-fixture'),
			(SELECT devices_installed FROM homebrew_inventory_package_rollups WHERE token='contended-fixture'),
			(SELECT outdated_devices FROM homebrew_inventory_package_rollups WHERE token='contended-fixture'),
			(SELECT installation FROM homebrew_inventory_package_installation_rollups WHERE token='contended-fixture'),
			(SELECT count(*) FROM audit_events WHERE event_type='device.erased' AND subject_id=$1)`, target, survivor).Scan(
			&targetPresent, &survivorPresent, &source, &installed, &outdated, &installation, &audits); err != nil {
			t.Fatal(err)
		}
		wantSource, wantOutdated, wantInstallation, wantAudits := 2, 1, "explicit", 0
		if erased {
			wantSource, wantOutdated, wantInstallation, wantAudits = 1, 0, "transitive", 1
		}
		if targetPresent == erased || !survivorPresent || source != wantSource || installed != wantSource ||
			outdated != wantOutdated || installation != wantInstallation || audits != wantAudits {
			t.Errorf("state after erased=%t: target=%t survivor=%t source=%d installed=%d outdated=%d installation=%s audit=%d",
				erased, targetPresent, survivorPresent, source, installed, outdated, installation, audits)
		}
	}
	lockRetired := func(t *testing.T, ctx context.Context) pgx.Tx {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		})
		var found uuid.UUID
		// Only model the existing correlation writer's retired-row lock. The
		// fixture never takes a second endpoint or constructs a lock cycle.
		if err := tx.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR NO KEY UPDATE NOWAIT`, target).Scan(&found); err != nil || found != target {
			t.Fatalf("hold synthetic retired row: %v", err)
		}
		return tx
	}

	t.Run("busy throughout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		lockRetired(t, ctx)
		receipt, err := eraser.Erase(ctx, request)
		if !errors.Is(err, device.ErrDeviceErasureUnavailable) || receipt != (device.ErasureReceipt{}) || ctx.Err() != nil {
			t.Fatalf("retired row stays busy: receipt=%+v err=%v context=%v", receipt, err, ctx.Err())
		}
		if trace.refusals < 2 || trace.timeouts != 0 || trace.rollbacks != trace.refusals {
			t.Errorf("busy retired row: want repeated immediate refusals and whole rollbacks; got refusals=%d timeouts=%d rollbacks=%d", trace.refusals, trace.timeouts, trace.rollbacks)
		}
		state(t, false)
	})

	t.Run("released after rollback", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		holder := lockRetired(t, ctx)
		*trace = retiredErasureTrace{firstRollback: func() {
			// Observe from another connection before retry starts. The current
			// erase attempt must have released both the gate and authority.
			if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
				var free bool
				if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('brewmdm.catalogue.availability.reconciliation.v1', 0))`).Scan(&free); err != nil {
					return err
				}
				if !free {
					return errors.New("erasure still holds the catalogue lock")
				}
				var session uuid.UUID
				return tx.QueryRow(ctx, `SELECT id FROM sessions WHERE id=$1 FOR UPDATE NOWAIT`, owner.sessionID).Scan(&session)
			}); err != nil {
				t.Fatalf("between attempts: %v", err)
			}
			state(t, false)
			if err := holder.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}}
		receipt, err := eraser.Erase(ctx, request)
		if err != nil || receipt.DeviceID != target.String() || receipt.ErasedByUserID != owner.userID.String() {
			t.Errorf("same request after retired-row release: receipt=%+v err=%v; want successful retry", receipt, err)
			return
		}
		if trace.refusals != 1 || trace.timeouts != 0 || trace.rollbacks != 1 {
			t.Errorf("retry: want one immediate refusal and rollback; got refusals=%d timeouts=%d rollbacks=%d", trace.refusals, trace.timeouts, trace.rollbacks)
		}
		state(t, true)
	})
}

type retiredErasureTrace struct {
	refusals, timeouts, rollbacks int
	firstRollback                 func()
}

type retiredErasureRollbackKey struct{}

func (*retiredErasureTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL == "rollback" {
		return context.WithValue(ctx, retiredErasureRollbackKey{}, true)
	}
	return ctx
}

func (trace *retiredErasureTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var database *pgconn.PgError
	if errors.As(data.Err, &database) && database.Code == "55P03" {
		trace.refusals++
		if strings.Contains(database.Message, "lock timeout") {
			trace.timeouts++
		}
	}
	if ctx.Value(retiredErasureRollbackKey{}) == true && data.Err == nil {
		trace.rollbacks++
		if trace.rollbacks == 1 && trace.firstRollback != nil {
			trace.firstRollback()
		}
	}
}

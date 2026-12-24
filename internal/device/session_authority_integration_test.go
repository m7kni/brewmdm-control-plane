package device

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestDeviceAuthorityResolveLocksEndpointBeforeSession(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	tokenDigest := bytes.Repeat([]byte{37}, sha256.Size)
	_, _ = seedTouchSession(ctx, t, harness, deviceID, keyID, tokenDigest)

	blocker, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin endpoint blocker: %v", err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 FOR UPDATE`, deviceID); err != nil {
		t.Fatalf("lock endpoint: %v", err)
	}

	started := make(chan uint32, 1)
	resolved := make(chan error, 1)
	go func() {
		resolved <- store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			started <- tx.Conn().PgConn().PID()
			_, err := deviceauthority.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
			return err
		})
	}()
	pid := <-started
	for {
		var waiting bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT COALESCE(wait_event_type = 'Lock', false) FROM pg_stat_activity WHERE pid = $1`, pid).Scan(&waiting); err != nil {
			t.Fatalf("read authority resolver wait state: %v", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-resolved:
			t.Fatalf("authority resolver completed before endpoint blocker released: %v", err)
		case <-ctx.Done():
			t.Fatal("authority resolver did not wait on endpoint lock")
		case <-time.After(10 * time.Millisecond):
		}
	}

	probe, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin session probe: %v", err)
	}
	_, err = probe.Exec(ctx, `SELECT id FROM device_sessions WHERE token_digest = $1 FOR UPDATE NOWAIT`, tokenDigest)
	_ = probe.Rollback(context.Background())
	if err != nil {
		t.Fatal("device authority locked session before endpoint")
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("release endpoint blocker: %v", err)
	}
	if err := <-resolved; err != nil {
		t.Fatalf("authority resolver after ordered interleaving: %v", err)
	}
}

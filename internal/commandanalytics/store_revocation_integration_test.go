package commandanalytics

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
)

// The route authorizes the device before it reads the report, so each writer
// checks the device again.
func TestReportsRefuseADeviceRevokedAfterAuthorization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startSchema(t)
	pool := harness.ApplicationPool()
	store := NewStore(pool)
	device := seedDevice(ctx, t, harness)
	if _, err := pool.Exec(ctx, `UPDATE command_analytics_user_origin_control SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	report := brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z"}
	for name, err := range map[string]error{
		"report":             store.Record(ctx, device.String(), report),
		"user-origin report": store.RecordUserOrigin(ctx, device.String(), report),
		"user-origin status": store.RecordUserOriginStatus(ctx, device.String(), UserOriginAvailable),
	} {
		if !errors.Is(err, ErrDeviceInactive) {
			t.Errorf("%s from a revoked device: %v, want ErrDeviceInactive", name, err)
		}
	}
	var written int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM command_analytics_windows)+(SELECT count(*) FROM command_analytics_user_origin_windows)+(SELECT count(*) FROM command_analytics_user_origin_statuses)`).Scan(&written); err != nil || written != 0 {
		t.Fatalf("a revoked device wrote %d analytics rows (%v)", written, err)
	}
}

// A report that meets a revocation still in progress waits for it, then refuses.
func TestReportWaitsForARevocationInProgress(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	harness := startSchema(t)
	pool := harness.ApplicationPool()
	device := seedDevice(ctx, t, harness)
	revocation, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = revocation.Rollback(context.Background()) })
	if _, err := revocation.Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	reported := make(chan error, 1)
	go func() {
		reported <- NewStore(pool).Record(ctx, device.String(), brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z"})
	}()
	select {
	case err := <-reported:
		t.Fatalf("report did not wait for the revocation: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := revocation.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-reported; !errors.Is(err, ErrDeviceInactive) {
		t.Fatalf("report after the revocation: %v, want ErrDeviceInactive", err)
	}
}

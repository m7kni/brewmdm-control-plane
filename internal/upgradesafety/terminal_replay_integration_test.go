package upgradesafety

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

// TestTerminalReplayMaterialIsRemovedAfterTheBoundOnServerTimeAlone pins the
// frozen retention contract: a terminal deferral's exact replay material is
// replayable until terminalReplayRetentionSeconds after the terminal status,
// gone from that instant, and removed by the server sweep, although the
// endpoint never reports again. Only the server clock advances.
func TestTerminalReplayMaterialIsRemovedAfterTheBoundOnServerTimeAlone(t *testing.T) {
	ctx := context.Background()
	harness := startUpgradeSafetySchema(t)
	device, other := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{device, other} {
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at) VALUES ($1,'upgrade-safety-terminal','test','active',clock_timestamp())`, id); err != nil {
			t.Fatal(err)
		}
	}
	service := NewService(harness.ApplicationPool(), offerResolver{}, startVerifier{})
	initial := testStatus(t, device, 0, nil, protocol.StateV1Evaluating, 0)
	reportStatus(ctx, t, service, device, initial)
	closure := testStatus(t, device, 1, &initial.StatusDigest, protocol.StateV1SupersededPolicyChanged, 0)
	terminal := reportStatus(ctx, t, service, device, closure)
	// A second, still-open deferral on another device must survive every sweep.
	open := withDeferralID(t, testStatus(t, other, 0, nil, protocol.StateV1Evaluating, 0), "10000000-0000-4000-8000-000000000002")
	reportStatus(ctx, t, service, other, open)

	var terminalAt, expiresAt time.Time
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT terminal_at, terminal_replay_expires_at FROM upgrade_safety_deferrals WHERE deferral_id=$1`, closure.DeferralID).Scan(&terminalAt, &expiresAt); err != nil {
		t.Fatal(err)
	}
	if want := time.Duration(protocol.TerminalReplayRetentionSeconds) * time.Second; expiresAt.Sub(terminalAt) != want {
		t.Fatalf("terminal replay expiry = terminal + %s, want + %s", expiresAt.Sub(terminalAt), want)
	}
	var openExpiry *time.Time
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT terminal_replay_expires_at FROM upgrade_safety_deferrals WHERE deferral_id=$1`, open.DeferralID).Scan(&openExpiry); err != nil || openExpiry != nil {
		t.Fatalf("open deferral expiry = %v, %v; want none", openExpiry, err)
	}

	setServerTime := func(at time.Time) {
		service.now = func(context.Context, pgx.Tx) (time.Time, error) { return at, nil }
	}
	// One microsecond before the bound: still replayable and not swept.
	setServerTime(expiresAt.Add(-time.Microsecond))
	if removed, err := service.SweepExpiredTerminalReplay(ctx, 1000); err != nil || removed != 0 {
		t.Fatalf("sweep before the bound removed %d, %v; want 0", removed, err)
	}
	if replay := reportStatus(ctx, t, service, device, closure); !replay.Replayed || replay.Receipt != terminal.Receipt {
		t.Fatalf("replay before the bound = %#v, want the stored receipt", replay)
	}
	// At the bound: gone at once, even before the sweep runs.
	setServerTime(expiresAt)
	for _, status := range []Status{closure, initial} {
		if _, err := service.Report(ctx, device.String(), mustJSON(t, status)); !errors.Is(err, ErrExpired) {
			t.Fatalf("replay of sequence %d at the bound = %v, want expired", status.Sequence, err)
		}
	}
	if got := replayEntries(ctx, t, harness.MigrationPool(), closure.DeferralID); got != 2 {
		t.Fatalf("replay entries before the sweep = %d, want 2", got)
	}
	// The sweep needs no report from the endpoint and works in bounded batches.
	if removed, err := service.SweepExpiredTerminalReplay(ctx, 1); err != nil || removed != 1 {
		t.Fatalf("first batch removed %d, %v; want 1", removed, err)
	}
	if removed, err := service.SweepExpiredTerminalReplay(ctx, 1000); err != nil || removed != 1 {
		t.Fatalf("second batch removed %d, %v; want 1", removed, err)
	}
	if got := replayEntries(ctx, t, harness.MigrationPool(), closure.DeferralID); got != 0 {
		t.Fatalf("replay entries after the sweep = %d, want 0", got)
	}
	setServerTime(expiresAt.Add(365 * 24 * time.Hour))
	if removed, err := service.SweepExpiredTerminalReplay(ctx, 1000); err != nil || removed != 0 {
		t.Fatalf("sweep with only an open deferral left removed %d, %v; want 0", removed, err)
	}
	if got := replayEntries(ctx, t, harness.MigrationPool(), open.DeferralID); got != 1 {
		t.Fatalf("open deferral replay entries = %d, want 1", got)
	}
	// The chain head stays: an expired coordinate is gone, never new.
	if _, err := service.Report(ctx, device.String(), mustJSON(t, closure)); !errors.Is(err, ErrExpired) {
		t.Fatalf("replay after the sweep = %v, want expired", err)
	}
	after := testStatus(t, device, 2, &closure.StatusDigest, protocol.StateV1Evaluating, 0)
	if _, err := service.Report(ctx, device.String(), mustJSON(t, after)); !errors.Is(err, ErrConflict) {
		t.Fatalf("report after a terminal status = %v, want conflict", err)
	}
	projection, err := service.List(ctx, device.String())
	if err != nil || len(projection) != 1 || projection[0].State != protocol.StateV1SupersededPolicyChanged {
		t.Fatalf("projection after the sweep = %#v, %v", projection, err)
	}
}

func TestSweepRefusesAnUnboundedBatch(t *testing.T) {
	service := NewService(nil, offerResolver{}, startVerifier{})
	if _, err := service.SweepExpiredTerminalReplay(context.Background(), 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("sweep without a pool = %v, want unavailable", err)
	}
}

func withDeferralID(t *testing.T, status Status, id string) Status {
	t.Helper()
	status.DeferralID = id
	_, calculated, err := protocol.StatusDigestV1(status)
	if err != nil {
		t.Fatal(err)
	}
	status.StatusDigest = calculated
	return status
}

func mustJSON(t *testing.T, status Status) []byte {
	t.Helper()
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func replayEntries(ctx context.Context, t *testing.T, pool *pgxpool.Pool, deferralID string) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM upgrade_safety_deferral_events WHERE deferral_id=$1`, deferralID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

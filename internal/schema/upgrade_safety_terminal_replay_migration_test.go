package schema_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/upgradesafety"
)

// TestUpgradeSafetyTerminalReplayMigration161BackfillsLegacyTerminalRows walks
// a populated predecessor forward: a terminal deferral that has no recorded
// replay expiry is backfilled as already expired before the expiry constraint
// is added, every replay entry is bound to its parent by (device_id,
// deferral_id), and the first sweep retires the legacy terminal material while
// an open deferral keeps its own.
func TestUpgradeSafetyTerminalReplayMigration161BackfillsLegacyTerminalRows(t *testing.T) {
	ctx := t.Context()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "161" })
	if index < 0 {
		t.Fatal("missing upgrade-safety terminal replay migration 161")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	app := h.ApplicationPool()
	terminalDevice, openDevice := uuid.New(), uuid.New()
	terminalDeferral, openDeferral, ownerID := uuid.New(), uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1,'owner','active')`, ownerID); err != nil {
		t.Fatal(err)
	}
	for _, device := range []uuid.UUID{terminalDevice, openDevice} {
		if _, err := app.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at) VALUES ($1, $3, 'test', 'active', $2, now())`, device, ownerID, "Upgrade safety predecessor "+device.String()); err != nil {
			t.Fatal(err)
		}
	}
	digest := func(seed byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{seed}, 32)) }
	terminalAt := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	insertDeferral := func(deferral, device uuid.UUID, state string, sequence byte, terminal *time.Time) {
		t.Helper()
		if _, err := app.Exec(ctx, `INSERT INTO upgrade_safety_deferrals (deferral_id, device_id, operation_id, delivery_attempt_id, offer_digest, policy_effective_revision, policy_authenticated_envelope_digest, package_kind, package_identity, target_version, upgrade_requirement_id, deadline_at, deadline_disposition, state, deferral_count, sequence, status_digest, accepted_at, terminal_at)
			VALUES ($1, $2, $3, $4, $5, 7, $6, 'formula', 'homebrew/core/hello', '2.12.3', $7, NULL, 'not-reached', $8, 0, $9, $10, $11, $12)`,
			deferral, device, uuid.New(), uuid.New(), digest(1), digest(2), uuid.New(), state, int64(sequence), digest(3+sequence), terminalAt, terminal); err != nil {
			t.Fatal(err)
		}
	}
	insertEvent := func(deferral uuid.UUID, sequence byte) {
		t.Helper()
		if _, err := app.Exec(ctx, `INSERT INTO upgrade_safety_deferral_events (deferral_id, sequence, status_digest, accepted_at, receipt) VALUES ($1, $2, $3, $4, '{"fixture":true}')`, deferral, int64(sequence), digest(3+sequence), terminalAt); err != nil {
			t.Fatal(err)
		}
	}
	insertDeferral(terminalDeferral, terminalDevice, "superseded-policy-changed", 1, &terminalAt)
	insertEvent(terminalDeferral, 0)
	insertEvent(terminalDeferral, 1)
	insertDeferral(openDeferral, openDevice, "evaluating", 0, nil)
	insertEvent(openDeferral, 0)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from fresh target")
	}

	var backfilled time.Time
	if err := app.QueryRow(ctx, `SELECT terminal_replay_expires_at FROM upgrade_safety_deferrals WHERE deferral_id=$1`, terminalDeferral).Scan(&backfilled); err != nil || !backfilled.Equal(terminalAt) {
		t.Fatalf("legacy terminal expiry = %v, %v; want already expired at %v", backfilled, err, terminalAt)
	}
	var openExpiry *time.Time
	if err := app.QueryRow(ctx, `SELECT terminal_replay_expires_at FROM upgrade_safety_deferrals WHERE deferral_id=$1`, openDeferral).Scan(&openExpiry); err != nil || openExpiry != nil {
		t.Fatalf("open deferral expiry = %v, %v; want none", openExpiry, err)
	}
	var unbound int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM upgrade_safety_deferral_events AS event JOIN upgrade_safety_deferrals AS deferral USING (deferral_id) WHERE event.device_id IS DISTINCT FROM deferral.device_id`).Scan(&unbound); err != nil || unbound != 0 {
		t.Fatalf("replay entries not bound to their parent device = %d, %v", unbound, err)
	}

	var pgErr *pgconn.PgError
	_, err = app.Exec(ctx, `INSERT INTO upgrade_safety_deferral_events (device_id, deferral_id, sequence, status_digest, accepted_at, receipt) VALUES ($1, $2, 1, $3, now(), '{}')`, terminalDevice, openDeferral, digest(9))
	if !errors.As(err, &pgErr) || pgErr.Code != "23503" || pgErr.ConstraintName != "upgrade_safety_deferral_events_parent_fkey" {
		t.Fatalf("replay entry under another device's deferral: want parent foreign-key violation, got %v", err)
	}
	_, err = app.Exec(ctx, `UPDATE upgrade_safety_deferrals SET terminal_replay_expires_at=NULL WHERE deferral_id=$1`, terminalDeferral)
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "upgrade_safety_deferrals_terminal_replay_expiry_check" {
		t.Fatalf("terminal row without expiry: want expiry CHECK violation, got %v", err)
	}

	removed, err := upgradesafety.NewService(app, nil, nil).SweepExpiredTerminalReplay(ctx, 1000)
	if err != nil || removed != 2 {
		t.Fatalf("first sweep after the migration removed %d, %v; want the 2 legacy terminal entries", removed, err)
	}
	var remaining int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM upgrade_safety_deferral_events WHERE deferral_id=$1`, openDeferral).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("open deferral replay entries after the sweep = %d, %v; want 1", remaining, err)
	}
}

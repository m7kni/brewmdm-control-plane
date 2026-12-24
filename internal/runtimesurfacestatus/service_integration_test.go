package runtimesurfacestatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	contract "github.com/m7kni/brewmdm-protocol/go/runtimesurfacestatus"
)

func TestReportProjectsFirstReplayNewerAndStaleStatuses(t *testing.T) {
	ctx := context.Background()
	harness := startRuntimeSurfaceStatusSchema(t)
	token, deviceID := seedRuntimeSurfaceStatusAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool())
	now := time.Date(2026, 8, 29, 20, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return now }
	firstAt := now.Add(-2 * time.Minute)

	first, err := service.Report(ctx, token, runtimeSurfaceStatusBytes(t, contract.StateV1StartupRetrying, firstAt))
	if err != nil || first.Status != "committed" || first.Current.State != string(contract.StateV1StartupRetrying) || !first.Current.ReportedAt.Equal(firstAt) || first.Current.UpdatedAt.IsZero() {
		t.Fatalf("first Report() = %#v, %v", first, err)
	}
	replay, err := service.Report(ctx, token, runtimeSurfaceStatusBytes(t, contract.StateV1StartupRetrying, firstAt))
	if err != nil || replay.Status != "replayed" || replay.Current != first.Current {
		t.Fatalf("replayed Report() = %#v, %v; want unchanged %#v", replay, err, first.Current)
	}

	newerAt := firstAt.Add(time.Minute)
	newer, err := service.Report(ctx, token, runtimeSurfaceStatusBytes(t, contract.StateV1SurfacesReady, newerAt))
	if err != nil || newer.Status != "committed" || newer.Current.State != string(contract.StateV1SurfacesReady) || !newer.Current.ReportedAt.Equal(newerAt) || newer.Current.UpdatedAt.Before(first.Current.UpdatedAt) {
		t.Fatalf("newer Report() = %#v, %v", newer, err)
	}
	stale, err := service.Report(ctx, token, runtimeSurfaceStatusBytes(t, contract.StateV1StartupRetrying, firstAt.Add(-time.Minute)))
	if err != nil || stale.Status != "ignored" || stale.Current != newer.Current {
		t.Fatalf("stale Report() = %#v, %v; want unchanged %#v", stale, err, newer.Current)
	}

	var rows int
	var state string
	var reportedAt, updatedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), min(state), min(reported_at), min(updated_at) FROM device_runtime_surface_status WHERE device_id=$1`, deviceID).Scan(&rows, &state, &reportedAt, &updatedAt); err != nil {
		t.Fatalf("read projected status: %v", err)
	}
	if rows != 1 || state != string(contract.StateV1SurfacesReady) || !reportedAt.Equal(newerAt) || !updatedAt.Equal(newer.Current.UpdatedAt) {
		t.Fatalf("projection rows=%d state=%q reportedAt=%s updatedAt=%s, want one row matching %#v", rows, state, reportedAt, updatedAt, newer.Current)
	}
}

func TestReportRejectsEqualTimestampConflictInvalidFutureAndUnauthorized(t *testing.T) {
	ctx := context.Background()
	harness := startRuntimeSurfaceStatusSchema(t)
	token, deviceID := seedRuntimeSurfaceStatusAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool())
	now := time.Date(2026, 8, 29, 20, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return now }
	reportedAt := now.Add(-time.Minute)
	committed, err := service.Report(ctx, token, runtimeSurfaceStatusBytes(t, contract.StateV1StartupRetrying, reportedAt))
	if err != nil {
		t.Fatalf("seed Report() error = %v", err)
	}

	if _, err := service.Report(ctx, token, runtimeSurfaceStatusBytes(t, contract.StateV1SurfacesReady, reportedAt)); !errors.Is(err, ErrConflict) {
		t.Fatalf("equal-time conflicting Report() error = %v, want %v", err, ErrConflict)
	}
	if _, err := service.Report(ctx, token, []byte(`{"schemaId":"wrong"}`)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid Report() error = %v, want %v", err, ErrInvalidInput)
	}
	future := now.Add(time.Duration(contract.RuntimeSurfaceStatusMaximumFutureSkewMillisecondsV1+1) * time.Millisecond)
	if _, err := service.Report(ctx, token, runtimeSurfaceStatusBytes(t, contract.StateV1SurfacesReady, future)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("future Report() error = %v, want %v", err, ErrInvalidInput)
	}
	missing := endpoint.SessionTokenDigest(bytes.Repeat([]byte{0x7f}, 32))
	if _, err := service.Report(ctx, missing, runtimeSurfaceStatusBytes(t, contract.StateV1SurfacesReady, now)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unauthorized Report() error = %v, want %v", err, ErrUnauthorized)
	}

	var state string
	var currentReportedAt, currentUpdatedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state, reported_at, updated_at FROM device_runtime_surface_status WHERE device_id=$1`, deviceID).Scan(&state, &currentReportedAt, &currentUpdatedAt); err != nil {
		t.Fatalf("read status after refusals: %v", err)
	}
	if state != string(contract.StateV1StartupRetrying) || !currentReportedAt.Equal(reportedAt) || !currentUpdatedAt.Equal(committed.Current.UpdatedAt) {
		t.Fatalf("status changed after refusals: state=%q reportedAt=%s updatedAt=%s", state, currentReportedAt, currentUpdatedAt)
	}
}

func runtimeSurfaceStatusBytes(t *testing.T, state contract.StateV1, reportedAt time.Time) []byte {
	t.Helper()
	raw, err := json.Marshal(contract.StatusV1{
		SchemaID:                   contract.RuntimeSurfaceStatusSchemaIDV1,
		ProtocolVersion:            contract.RuntimeSurfaceStatusV1ProtocolVersion,
		State:                      state,
		ReportedAtUnixMilliseconds: uint64(reportedAt.UnixMilli()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func startRuntimeSurfaceStatusSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedRuntimeSurfaceStatusAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness) (endpoint.SessionTokenDigest, uuid.UUID) {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	token := endpoint.SessionTokenDigest(bytes.Repeat([]byte{0x61}, 32))
	db := harness.ApplicationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, 'runtime surface endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("runtime-surface-public-key")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`, challengeID, deviceID, keyID, []byte("runtime-surface-challenge"), []byte("runtime-surface-body")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, deviceID, keyID, challengeID, token); err != nil {
		t.Fatal(err)
	}
	return token, deviceID
}

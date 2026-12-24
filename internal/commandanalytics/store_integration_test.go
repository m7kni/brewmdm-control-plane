package commandanalytics

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"sort"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
)

func TestStoreRoundTripsCountersAndTruncation(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	deviceID := seedDevice(ctx, t, harness)
	store := NewStore(harness.ApplicationPool())
	telemetry := brewcommandtelemetry.TelemetryV1{
		HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z", Truncated: true,
		Counters: []brewcommandtelemetry.CounterV1{{Subcommand: brewcommandtelemetry.BrewSubcommandV1Install, ArgumentShape: brewcommandtelemetry.BrewArgumentShapeV1SinglePackage, InvocationCount: 3, LastRunAt: "2026-08-14T10:04:00Z"}},
	}
	if err := store.Record(ctx, deviceID.String(), telemetry); err != nil {
		t.Fatalf("Record() = %v", err)
	}
	windows, err := store.Windows(ctx, deviceID.String())
	if err != nil {
		t.Fatalf("Windows() = %v", err)
	}
	if len(windows) != 1 || !windows[0].Truncated || len(windows[0].Counters) != 1 || windows[0].Counters[0].InvocationCount != 3 {
		t.Fatalf("round trip = %#v", windows)
	}
}

func TestUserOriginDisablePurgesOnlyUserOriginWindows(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	deviceID := seedDevice(ctx, t, harness)
	store := NewStore(harness.ApplicationPool())
	telemetry := brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z"}
	if err := store.Record(ctx, deviceID.String(), telemetry); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordUserOrigin(ctx, deviceID.String(), telemetry); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordUserOriginStatus(ctx, deviceID.String(), UserOriginAvailable); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE command_analytics_user_origin_control SET enabled=false WHERE singleton; DELETE FROM command_analytics_user_origin_statuses; DELETE FROM command_analytics_user_origin_windows`); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordUserOrigin(ctx, deviceID.String(), telemetry); !errors.Is(err, ErrUserOriginDisabled) {
		t.Fatalf("disabled record error=%v", err)
	}
	var owned, userWindows, statuses int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM command_analytics_windows), (SELECT count(*) FROM command_analytics_user_origin_windows), (SELECT count(*) FROM command_analytics_user_origin_statuses)`).Scan(&owned, &userWindows, &statuses); err != nil {
		t.Fatal(err)
	}
	if owned != 1 || userWindows != 0 || statuses != 0 {
		t.Fatalf("owned=%d userWindows=%d statuses=%d", owned, userWindows, statuses)
	}
}

func TestUserOriginReadPrecedenceAndAcceptedAtFreshness(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	deviceID := seedDevice(ctx, t, harness)
	store := NewStore(harness.ApplicationPool())

	assertUserOriginStatus(ctx, t, store, deviceID, UserOriginHandoffUnavailable, false)
	if err := store.RecordUserOriginStatus(ctx, deviceID.String(), UserOriginAvailable); err != nil {
		t.Fatal(err)
	}
	assertUserOriginStatus(ctx, t, store, deviceID, UserOriginNoCurrentWindow, false)

	// Window event time is deliberately old: freshness is server accepted_at.
	telemetry := brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2020-01-01T10:00:00Z", WindowEndedAt: "2020-01-01T10:05:00Z"}
	if err := store.RecordUserOrigin(ctx, deviceID.String(), telemetry); err != nil {
		t.Fatal(err)
	}
	assertUserOriginStatus(ctx, t, store, deviceID, UserOriginAvailable, true)

	if err := store.RecordUserOriginStatus(ctx, deviceID.String(), UserOriginExternalManagerPresent); err != nil {
		t.Fatal(err)
	}
	assertUserOriginStatus(ctx, t, store, deviceID, UserOriginExternalManagerPresent, false)

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE command_analytics_user_origin_statuses SET accepted_at=clock_timestamp()-interval '901 seconds' WHERE device_id=$1`, deviceID); err != nil {
		t.Fatal(err)
	}
	assertUserOriginStatus(ctx, t, store, deviceID, UserOriginHandoffUnavailable, false)

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE command_analytics_user_origin_statuses SET status='available', accepted_at=clock_timestamp() WHERE device_id=$1`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE command_analytics_user_origin_windows SET accepted_at=clock_timestamp()-interval '901 seconds' WHERE device_id=$1`, deviceID); err != nil {
		t.Fatal(err)
	}
	assertUserOriginStatus(ctx, t, store, deviceID, UserOriginNoCurrentWindow, false)

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE command_analytics_user_origin_control SET enabled=false WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	assertUserOriginStatus(ctx, t, store, deviceID, UserOriginOwnerDisabled, false)
	if UserOriginFreshness != 900*time.Second {
		t.Fatalf("freshness=%s", UserOriginFreshness)
	}
}

func TestUserOriginReadSerializesWithOwnerDisable(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	deviceID := seedDevice(ctx, t, harness)
	seedCurrentUserOriginWindow(ctx, t, harness, deviceID)
	reachedWindow := make(chan struct{})
	releaseRead := make(chan struct{})
	store := &Store{pool: harness.ApplicationPool(), userOriginWindowRead: func() {
		close(reachedWindow)
		<-releaseRead
	}}
	readResult := make(chan UserOriginAvailability, 1)
	readError := make(chan error, 1)
	go func() {
		result, err := store.UserOrigin(ctx, deviceID.String())
		readResult <- result
		readError <- err
	}()
	<-reachedWindow
	disabled := make(chan error, 1)
	go func() {
		_, err := harness.ApplicationPool().Exec(ctx, `UPDATE command_analytics_user_origin_control SET enabled=false WHERE singleton; DELETE FROM command_analytics_user_origin_statuses; DELETE FROM command_analytics_user_origin_windows`)
		disabled <- err
	}()
	select {
	case err := <-disabled:
		t.Fatalf("disable completed while read held the control lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseRead)
	result := <-readResult
	if err := <-readError; err != nil {
		t.Fatal(err)
	}
	if result.Status != UserOriginAvailable || result.Window == nil || len(result.Window.Counters) != 1 {
		t.Fatalf("read lost its pre-disable projection: %#v", result)
	}
	if err := <-disabled; err != nil {
		t.Fatal(err)
	}
	assertUserOriginStatus(ctx, t, NewStore(harness.ApplicationPool()), deviceID, UserOriginOwnerDisabled, false)
}

func TestUserOriginReadLocksWindowAgainstRetentionSweep(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	deviceID := seedDevice(ctx, t, harness)
	seedCurrentUserOriginWindow(ctx, t, harness, deviceID)
	reachedWindow := make(chan struct{})
	releaseRead := make(chan struct{})
	store := &Store{pool: harness.ApplicationPool(), userOriginWindowRead: func() {
		close(reachedWindow)
		<-releaseRead
	}}
	readDone := make(chan UserOriginAvailability, 1)
	go func() {
		result, _ := store.UserOrigin(ctx, deviceID.String())
		readDone <- result
	}()
	<-reachedWindow
	sweepTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := Sweep(ctx, sweepTx, time.Date(2026, 8, 14, 11, 0, 0, 0, time.UTC), 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := sweepTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if deleted != 0 {
		t.Fatalf("sweep removed a window locked by an active read: %d", deleted)
	}
	close(releaseRead)
	result := <-readDone
	if result.Status != UserOriginAvailable || result.Window == nil || len(result.Window.Counters) != 1 {
		t.Fatalf("read became a false zero during sweep: %#v", result)
	}
}

func seedCurrentUserOriginWindow(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID uuid.UUID) {
	t.Helper()
	store := NewStore(harness.ApplicationPool())
	if err := store.RecordUserOriginStatus(ctx, deviceID.String(), UserOriginAvailable); err != nil {
		t.Fatal(err)
	}
	telemetry := brewcommandtelemetry.TelemetryV1{
		HashRevision:    brewcommandtelemetry.HashRevisionV1,
		WindowStartedAt: "2026-08-14T10:00:00Z",
		WindowEndedAt:   "2026-08-14T10:05:00Z",
		Counters:        []brewcommandtelemetry.CounterV1{{Subcommand: brewcommandtelemetry.BrewSubcommandV1Install, ArgumentShape: brewcommandtelemetry.BrewArgumentShapeV1None, InvocationCount: 1, LastRunAt: "2026-08-14T10:04:00Z"}},
	}
	if err := store.RecordUserOrigin(ctx, deviceID.String(), telemetry); err != nil {
		t.Fatal(err)
	}
}

func assertUserOriginStatus(ctx context.Context, t *testing.T, store *Store, deviceID uuid.UUID, want UserOriginStatus, wantWindow bool) {
	t.Helper()
	result, err := store.UserOrigin(ctx, deviceID.String())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != want || (result.Window != nil) != wantWindow {
		t.Fatalf("UserOrigin() status=%q window=%#v, want status=%q window=%t", result.Status, result.Window, want, wantWindow)
	}
	if wantWindow && (result.WindowAcceptedAt == nil || len(result.Window.Counters) != 0) {
		t.Fatalf("current empty window did not remain a true zero: %#v", result)
	}
}

func TestFleetScopesToOneDeviceAndDisclosesBound(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	wanted, unwanted := seedDevice(ctx, t, harness), seedDevice(ctx, t, harness)
	store := NewStore(harness.ApplicationPool())
	for _, entry := range []struct {
		device  uuid.UUID
		command brewcommandtelemetry.BrewSubcommandV1
	}{
		{wanted, brewcommandtelemetry.BrewSubcommandV1Install},
		{unwanted, brewcommandtelemetry.BrewSubcommandV1Upgrade},
	} {
		if err := store.Record(ctx, entry.device.String(), brewcommandtelemetry.TelemetryV1{
			HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z",
			Counters: []brewcommandtelemetry.CounterV1{{Subcommand: entry.command, ArgumentShape: brewcommandtelemetry.BrewArgumentShapeV1SinglePackage, InvocationCount: 1, LastRunAt: "2026-08-14T10:04:00Z"}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	scoped, err := store.Fleet(ctx, wanted.String(), 1)
	if err != nil || len(scoped) != 1 || scoped[0].DeviceID != wanted.String() || len(scoped[0].Counters) != 1 || scoped[0].Counters[0].Subcommand != "install" {
		t.Fatalf("scoped fleet=%#v err=%v", scoped, err)
	}
	bounded, err := store.Fleet(ctx, "", 1)
	if err != nil || len(bounded) != 1 || !bounded[0].Truncated {
		t.Fatalf("bounded fleet=%#v err=%v", bounded, err)
	}
}

func TestSweepBoundsAndRemovesBothCommandAnalyticsOrigins(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	deviceID := seedDevice(ctx, t, harness)
	store := NewStore(harness.ApplicationPool())
	for _, window := range []struct {
		start string
		end   string
	}{
		{start: "2026-08-14T10:00:00Z", end: "2026-08-14T10:05:00Z"},
		{start: "2026-08-14T12:00:00Z", end: "2026-08-14T12:05:00Z"},
	} {
		telemetry := brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: window.start, WindowEndedAt: window.end}
		if err := store.Record(ctx, deviceID.String(), telemetry); err != nil {
			t.Fatal(err)
		}
		if err := store.RecordUserOrigin(ctx, deviceID.String(), telemetry); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	deleted, err := Sweep(ctx, tx, time.Date(2026, 8, 14, 11, 0, 0, 0, time.UTC), 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var owned, userOrigin int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM command_analytics_windows),(SELECT count(*) FROM command_analytics_user_origin_windows)`).Scan(&owned, &userOrigin); err != nil {
		t.Fatal(err)
	}
	if deleted != 2 || owned != 1 || userOrigin != 1 {
		t.Fatalf("deleted=%d retained owned=%d user-origin=%d", deleted, owned, userOrigin)
	}
}

func startSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := make([]string, 0, len(entries))
	source := os.DirFS("../../db/schema")
	for _, entry := range entries {
		if !entry.IsDir() && entry.Name()[len(entry.Name())-4:] == ".sql" {
			files = append(files, entry.Name())
		}
	}
	sort.Strings(files)
	mapFS := make(fstest.MapFS, len(files))
	for _, name := range files {
		raw, readErr := fs.ReadFile(source, name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		mapFS[name] = &fstest.MapFile{Data: raw}
	}
	schema, err := appschema.BuildSQLOnly(mapFS)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, schema)
}

func seedDevice(ctx context.Context, t *testing.T, harness *testdb.Harness) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1::uuid, 'analytics test ' || $1::text, 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

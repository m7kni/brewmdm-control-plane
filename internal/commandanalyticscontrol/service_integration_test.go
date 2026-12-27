package commandanalyticscontrol

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"sort"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
)

func TestOwnerControlAuthorityAndDeniedMutation(t *testing.T) {
	h := startControlSchema(t)
	ctx := context.Background()
	device := seedControlDevice(ctx, t, h)
	seedControlUserOrigin(ctx, t, h, device)
	service := NewService(h.ApplicationPool())

	for _, role := range []string{"operator", "auditor"} {
		candidate := seedControlSession(ctx, t, h, role, "general", "active", false, false)
		if err := service.SetUserOriginEnabled(ctx, false, candidate.user, candidate.session); !errors.Is(err, auth.ErrOwnerSessionForbidden) {
			t.Fatalf("%s: %v", role, err)
		}
		assertControlState(ctx, t, h, true, 1, 1, 1)
	}
	for _, candidate := range []controlSession{
		seedControlSession(ctx, t, h, "owner", "general", "active", true, false),
		seedControlSession(ctx, t, h, "owner", "general", "active", false, true),
		seedControlSession(ctx, t, h, "owner", "recovery", "active", false, false),
		seedControlSession(ctx, t, h, "owner", "general", "disabled", false, false),
	} {
		if err := service.SetUserOriginEnabled(ctx, false, candidate.user, candidate.session); !errors.Is(err, auth.ErrOwnerSessionUnavailable) {
			t.Fatalf("denied session: %v", err)
		}
		assertControlState(ctx, t, h, true, 1, 1, 1)
	}
	for _, malformed := range []controlSession{{user: "not-a-uuid", session: uuid.NewString()}, {user: uuid.NewString(), session: "not-a-uuid"}} {
		if err := service.SetUserOriginEnabled(ctx, false, malformed.user, malformed.session); !errors.Is(err, auth.ErrOwnerSessionUnavailable) {
			t.Fatalf("malformed session: %v", err)
		}
	}

	admin := seedControlSession(ctx, t, h, "admin", "general", "active", false, false)
	if err := service.SetUserOriginEnabled(ctx, false, admin.user, admin.session); err != nil {
		t.Fatal(err)
	}
	assertControlState(ctx, t, h, false, 0, 0, 0)
}

func TestOwnerControlReadUsesPersistedStateAndCurrentAuthority(t *testing.T) {
	h := startControlSchema(t)
	ctx := context.Background()
	service := NewService(h.ApplicationPool())
	owner := seedControlSession(ctx, t, h, "owner", "general", "active", false, false)
	other := seedControlSession(ctx, t, h, "operator", "general", "active", false, false)
	if _, err := service.UserOriginEnabled(ctx, other.user, other.session); !errors.Is(err, auth.ErrOwnerSessionForbidden) {
		t.Fatalf("operator read=%v", err)
	}
	for _, expected := range []bool{true, false} {
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE command_analytics_user_origin_control SET enabled=$1 WHERE singleton`, expected); err != nil {
			t.Fatal(err)
		}
		actual, err := service.UserOriginEnabled(ctx, owner.user, owner.session)
		if err != nil || actual != expected {
			t.Fatalf("persisted state=%t, read=%t err=%v", expected, actual, err)
		}
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, owner.user); err != nil {
		t.Fatal(err)
	}
	if enabled, err := service.UserOriginEnabled(ctx, owner.user, owner.session); err != nil || enabled {
		t.Fatalf("Admin read after role change: enabled=%t err=%v", enabled, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, owner.user); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UserOriginEnabled(ctx, owner.user, owner.session); !errors.Is(err, auth.ErrOwnerSessionForbidden) {
		t.Fatalf("demoted owner read=%v", err)
	}
}

func TestAuthorityChangeBeforeControlFailsClosed(t *testing.T) {
	h := startControlSchema(t)
	ctx := context.Background()
	device := seedControlDevice(ctx, t, h)
	seedControlUserOrigin(ctx, t, h, device)
	owner := seedControlSession(ctx, t, h, "owner", "general", "active", false, false)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, owner.user); err != nil {
		t.Fatal(err)
	}
	if err := NewService(h.ApplicationPool()).SetUserOriginEnabled(ctx, false, owner.user, owner.session); !errors.Is(err, auth.ErrOwnerSessionForbidden) {
		t.Fatalf("demoted owner=%v", err)
	}
	assertControlState(ctx, t, h, true, 1, 1, 1)
}

func TestReporterCommitBeforeOwnerDisableIsPurged(t *testing.T) {
	h := startControlSchema(t)
	ctx := context.Background()
	device := seedControlDevice(ctx, t, h)
	owner := seedControlSession(ctx, t, h, "owner", "general", "active", false, false)
	reporterTx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reporterTx.Rollback(ctx) })
	var enabled bool
	if err := reporterTx.QueryRow(ctx, `SELECT enabled FROM command_analytics_user_origin_control WHERE singleton FOR UPDATE`).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("reporter control lock enabled=%t err=%v", enabled, err)
	}
	seedControlUserOriginTx(ctx, t, reporterTx, device)
	disabled := make(chan error, 1)
	go func() {
		disabled <- NewService(h.ApplicationPool()).SetUserOriginEnabled(ctx, false, owner.user, owner.session)
	}()
	select {
	case err := <-disabled:
		t.Fatalf("disable completed before reporter commit: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := reporterTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-disabled:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("disable did not resume")
	}
	assertControlState(ctx, t, h, false, 0, 0, 0)
	telemetry := brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z"}
	if err := commandanalytics.NewStore(h.ApplicationPool()).RecordUserOrigin(ctx, device.String(), telemetry); !errors.Is(err, commandanalytics.ErrUserOriginDisabled) {
		t.Fatalf("report after disable=%v", err)
	}
}

type controlSession struct{ user, session string }

func seedControlSession(ctx context.Context, t *testing.T, h *testdb.Harness, role, scope, state string, revoked, expired bool) controlSession {
	t.Helper()
	user, session := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,$3) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role, state); err != nil {
		t.Fatal(err)
	}
	token := sha256.Sum256([]byte(session.String()))
	csrf := sha256.Sum256([]byte(user.String()))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at,revoked_at) VALUES($1,$2,$3,$4,$5,clock_timestamp(),clock_timestamp(),CASE WHEN $6 THEN clock_timestamp()-interval '1 second' ELSE 'infinity'::timestamptz END,'infinity'::timestamptz,CASE WHEN $7 THEN clock_timestamp() ELSE NULL END)`, session, user, scope, token[:], csrf[:], expired, revoked); err != nil {
		t.Fatal(err)
	}
	if scope == "general" {
		testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	}
	return controlSession{user: user.String(), session: session.String()}
}

func seedControlDevice(ctx context.Context, t *testing.T, h *testdb.Harness) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'control test','test','active',gen_random_uuid(),clock_timestamp(),'macos','/opt/homebrew')`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func seedControlUserOrigin(ctx context.Context, t *testing.T, h *testdb.Harness, id uuid.UUID) {
	t.Helper()
	for _, query := range controlUserOriginSeedQueries {
		if _, err := h.ApplicationPool().Exec(ctx, query, id); err != nil {
			t.Fatal(err)
		}
	}
}

func seedControlUserOriginTx(ctx context.Context, t *testing.T, tx pgx.Tx, id uuid.UUID) {
	t.Helper()
	for _, query := range controlUserOriginSeedQueries {
		if _, err := tx.Exec(ctx, query, id); err != nil {
			t.Fatal(err)
		}
	}
}

var controlUserOriginSeedQueries = []string{
	`INSERT INTO command_analytics_user_origin_statuses(device_id,status,accepted_at) VALUES($1,'available',clock_timestamp())`,
	`INSERT INTO command_analytics_user_origin_windows(device_id,window_started_at,window_ended_at,truncated,accepted_at) VALUES($1,'2026-08-14T10:00:00Z','2026-08-14T10:05:00Z',false,clock_timestamp())`,
	`INSERT INTO command_analytics_user_origin_counters(device_id,window_started_at,window_ended_at,subcommand,argument_shape,invocation_count,last_run_at) VALUES($1,'2026-08-14T10:00:00Z','2026-08-14T10:05:00Z','install','none',1,'2026-08-14T10:04:00Z')`,
}

func assertControlState(ctx context.Context, t *testing.T, h *testdb.Harness, enabled bool, statuses, windows, counters int) {
	t.Helper()
	var got bool
	var a, b, c int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT enabled FROM command_analytics_user_origin_control WHERE singleton),(SELECT count(*) FROM command_analytics_user_origin_statuses),(SELECT count(*) FROM command_analytics_user_origin_windows),(SELECT count(*) FROM command_analytics_user_origin_counters)`).Scan(&got, &a, &b, &c); err != nil || got != enabled || a != statuses || b != windows || c != counters {
		t.Fatalf("control=%t rows=%d/%d/%d err=%v", got, a, b, c, err)
	}
}

func startControlSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		if !entry.IsDir() && len(entry.Name()) > 4 && entry.Name()[len(entry.Name())-4:] == ".sql" {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	files := fstest.MapFS{}
	source := os.DirFS("../../db/schema")
	for _, name := range names {
		raw, err := fs.ReadFile(source, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	schema, err := appschema.BuildSQLOnly(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, schema)
}

package diagnostics

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/agentdiagnostics"
)

func TestOIDCMintedOwnerSessionReadsAndSetsDiagnosticsWithoutStepUp(t *testing.T) {
	harness := startDiagnosticsSchema(t)
	ctx := context.Background()
	owner := mintDiagnosticsOIDCSession(ctx, t, harness)
	deviceID := seedDiagnosticsDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())

	if _, err := service.Fleet(ctx, owner); err != nil {
		t.Fatalf("Fleet() with OIDC-minted owner session error = %v", err)
	}
	if _, err := service.Device(ctx, owner, deviceID); err != nil {
		t.Fatalf("Device() with OIDC-minted owner session error = %v", err)
	}
	levels := Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Info, RootHelper: agentdiagnostics.LevelV1Error}
	// Diagnostics levels are routine work: an Owner's sign-in is enough.
	if err := service.SetFleet(ctx, owner, levels, 60); err != nil {
		t.Fatalf("SetFleet() with OIDC-minted owner session error = %v", err)
	}
}

func TestServiceRejectsOutOfRangeExpiryWithoutWriting(t *testing.T) {
	harness := startDiagnosticsSchema(t)
	ctx := context.Background()
	owner := seedDiagnosticsOwner(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	levels := Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Info, RootHelper: agentdiagnostics.LevelV1Error}

	for _, seconds := range []uint64{0, agentdiagnostics.AgentDiagnosticsV1MaximumRaisedLevelSeconds + 1} {
		if err := service.SetFleet(ctx, owner, levels, seconds); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("SetFleet(%d) error = %v, want %v", seconds, err, ErrInvalidInput)
		}
	}
	var rows, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM fleet_diagnostics_levels`).Scan(&rows); err != nil {
		t.Fatalf("count diagnostics rows: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='diagnostics.levels.changed'`).Scan(&audits); err != nil {
		t.Fatalf("count diagnostics audits: %v", err)
	}
	if rows != 0 || audits != 0 {
		t.Fatalf("invalid expiry wrote rows=%d audits=%d", rows, audits)
	}
}

func TestListOverridesShowsOnlyActiveNamedGroupAndDeviceRows(t *testing.T) {
	harness := startDiagnosticsSchema(t)
	ctx := context.Background()
	owner := seedDiagnosticsOwner(ctx, t, harness)
	deviceID := seedDiagnosticsDevice(ctx, t, harness)
	groupID := seedDiagnosticsGroup(ctx, t, harness, owner.UserID, deviceID)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	levels := Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Info, RootHelper: agentdiagnostics.LevelV1Error}
	if err := service.SetDevice(ctx, owner, deviceID, levels, 60); err != nil {
		t.Fatal(err)
	}
	if err := service.SetGroup(ctx, owner, groupID, levels, 60); err != nil {
		t.Fatal(err)
	}
	page, err := service.ListOverrides(ctx, owner, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Groups) != 1 || page.Groups[0].ID != groupID || len(page.Devices) != 1 || page.Devices[0].ID != deviceID || page.NextGroupCursor != nil || page.NextDeviceCursor != nil {
		t.Fatalf("override page = %#v", page)
	}
	if page.Groups[0].Name == "" || page.Devices[0].Name == "" || page.Groups[0].Levels != levels || page.Devices[0].Levels != levels {
		t.Fatalf("override facts = %#v", page)
	}
	extraIDs := make([]uuid.UUID, 50)
	for i := range extraIDs {
		extraIDs[i] = uuid.New()
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		SELECT id, 'diagnostics device ' || id::text, 'test', 'active', clock_timestamp(), gen_random_uuid(),'macos','/opt/homebrew' FROM unnest($1::uuid[]) AS source(id)`, extraIDs); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_diagnostics_levels(device_id,daemon_level,containment_level,root_helper_level,issued_at,expires_at,set_by_user_id)
		SELECT id, 'debug', 'info', 'error', clock_timestamp(), clock_timestamp() + interval '60 seconds', $2 FROM unnest($1::uuid[]) AS source(id)`, extraIDs, owner.UserID); err != nil {
		t.Fatal(err)
	}
	first, err := service.ListOverrides(ctx, owner, "", "")
	if err != nil || len(first.Devices) != 50 || first.NextDeviceCursor == nil {
		t.Fatalf("first bounded page = %#v, %v", first, err)
	}
	second, err := service.ListOverrides(ctx, owner, "", *first.NextDeviceCursor)
	if err != nil || len(second.Devices) != 1 || second.NextDeviceCursor != nil {
		t.Fatalf("second bounded page = %#v, %v", second, err)
	}
	seen := make(map[string]bool)
	for _, item := range append(first.Devices, second.Devices...) {
		if seen[item.ID] {
			t.Fatalf("duplicate override %s", item.ID)
		}
		seen[item.ID] = true
	}
	if len(seen) != 51 {
		t.Fatalf("paginated overrides = %d, want 51", len(seen))
	}
	service.now = func() time.Time { return time.Now().UTC().Add(2 * time.Minute) }
	expired, err := service.ListOverrides(ctx, owner, "", "")
	if err != nil || len(expired.Groups) != 0 || len(expired.Devices) != 0 {
		t.Fatalf("expired overrides = %#v, %v", expired, err)
	}
	if _, err := service.ListOverrides(ctx, owner, "not-a-uuid", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad cursor error = %v", err)
	}
}

func TestServiceResolvesAndClearsScopesIndependentlyThenFallsBackOnExpiry(t *testing.T) {
	harness := startDiagnosticsSchema(t)
	ctx := context.Background()
	owner := seedDiagnosticsOwner(ctx, t, harness)
	deviceID := seedDiagnosticsDevice(ctx, t, harness)
	groupID := seedDiagnosticsGroup(ctx, t, harness, owner.UserID, deviceID)
	now := time.Now().UTC().Truncate(time.Microsecond).Add(time.Second)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	service.now = func() time.Time { return now }
	fleet := Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Info, RootHelper: agentdiagnostics.LevelV1Error}
	group := Levels{Daemon: agentdiagnostics.LevelV1Info, Containment: agentdiagnostics.LevelV1Error, RootHelper: agentdiagnostics.LevelV1Debug}
	device := Levels{Daemon: agentdiagnostics.LevelV1Error, Containment: agentdiagnostics.LevelV1Debug, RootHelper: agentdiagnostics.LevelV1Info}

	if err := service.SetFleet(ctx, owner, fleet, 120); err != nil {
		t.Fatalf("set fleet: %v", err)
	}
	seedDiagnosticsGroupLevels(ctx, t, harness, groupID, owner.UserID, group, now, now.Add(90*time.Second))
	if err := service.SetDevice(ctx, owner, deviceID, device, 60); err != nil {
		t.Fatalf("set device: %v", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceDevice, device)

	if err := service.ClearFleet(ctx, owner); err != nil {
		t.Fatalf("clear fleet: %v", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceDevice, device)

	if err := service.SetFleet(ctx, owner, fleet, 120); err != nil {
		t.Fatalf("reset fleet: %v", err)
	}
	if err := service.ClearDevice(ctx, owner, deviceID); err != nil {
		t.Fatalf("clear device: %v", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceGroup, group)

	if err := service.SetDevice(ctx, owner, deviceID, device, 60); err != nil {
		t.Fatalf("reset device: %v", err)
	}
	now = now.Add(60 * time.Second)
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceGroup, group)
	now = now.Add(30 * time.Second)
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceFleet, fleet)
	now = now.Add(30 * time.Second)
	wantDefault := Levels{Daemon: agentdiagnostics.DefaultLevelV1, Containment: agentdiagnostics.DefaultLevelV1, RootHelper: agentdiagnostics.DefaultLevelV1}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceDefault, wantDefault)

	var setAudits, clearAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE data->>'mutation'='set'), count(*) FILTER (WHERE data->>'mutation'='cleared')
		FROM audit_events WHERE event_type='diagnostics.levels.changed'`).Scan(&setAudits, &clearAudits); err != nil {
		t.Fatalf("read diagnostics audits: %v", err)
	}
	if setAudits != 4 || clearAudits != 2 {
		t.Fatalf("diagnostics audit counts = set %d clear %d", setAudits, clearAudits)
	}
}

func TestServiceMergesOverlappingCurrentGroupsAtTheLeastVerboseLevel(t *testing.T) {
	harness := startDiagnosticsSchema(t)
	ctx := context.Background()
	owner := seedDiagnosticsOwner(ctx, t, harness)
	deviceID := seedDiagnosticsDevice(ctx, t, harness)
	now := time.Now().UTC().Truncate(time.Microsecond).Add(time.Second)
	firstGroupID := seedDiagnosticsGroup(ctx, t, harness, owner.UserID, deviceID)
	secondGroupID := seedDiagnosticsGroup(ctx, t, harness, owner.UserID, deviceID)
	first := Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Error, RootHelper: agentdiagnostics.LevelV1Info}
	second := Levels{Daemon: agentdiagnostics.LevelV1Info, Containment: agentdiagnostics.LevelV1Debug, RootHelper: agentdiagnostics.LevelV1Error}
	seedDiagnosticsGroupLevels(ctx, t, harness, firstGroupID, owner.UserID, first, now.Add(-time.Minute), now.Add(50*time.Second))
	seedDiagnosticsGroupLevels(ctx, t, harness, secondGroupID, owner.UserID, second, now, now.Add(30*time.Second))
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	service.now = func() time.Time { return now }

	configuration, err := service.Resolve(ctx, deviceID)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	want := Levels{Daemon: agentdiagnostics.LevelV1Info, Containment: agentdiagnostics.LevelV1Error, RootHelper: agentdiagnostics.LevelV1Error}
	if configuration.Source != SourceGroup || configuration.Levels != want || !configuration.IssuedAt.Equal(now) || !configuration.ExpiresAt.Equal(now.Add(30*time.Second)) {
		t.Fatalf("Resolve() = %+v, want merged group=%+v issued=%s expires=%s", configuration, want, now, now.Add(30*time.Second))
	}
}

func TestServiceSetsAndClearsGroupWithAudit(t *testing.T) {
	harness := startDiagnosticsSchema(t)
	ctx := context.Background()
	owner := seedDiagnosticsOwner(ctx, t, harness)
	deviceID := seedDiagnosticsDevice(ctx, t, harness)
	groupID := seedDiagnosticsGroup(ctx, t, harness, owner.UserID, deviceID)
	now := time.Now().UTC().Add(time.Second)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	service.now = func() time.Time { return now }
	levels := Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Info, RootHelper: agentdiagnostics.LevelV1Error}

	if err := service.SetGroup(ctx, owner, groupID, levels, 60); err != nil {
		t.Fatalf("SetGroup() error = %v", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceGroup, levels)
	if err := service.ClearGroup(ctx, owner, groupID); err != nil {
		t.Fatalf("ClearGroup() error = %v", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceDefault, Levels{Daemon: agentdiagnostics.DefaultLevelV1, Containment: agentdiagnostics.DefaultLevelV1, RootHelper: agentdiagnostics.DefaultLevelV1})
	var setScope, clearScope string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT data->>'scope' FROM audit_events WHERE event_type='diagnostics.levels.changed' AND data->>'mutation'='set'`).Scan(&setScope); err != nil {
		t.Fatalf("read set audit: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT data->>'scope' FROM audit_events WHERE event_type='diagnostics.levels.changed' AND data->>'mutation'='cleared'`).Scan(&clearScope); err != nil {
		t.Fatalf("read clear audit: %v", err)
	}
	if setScope != string(audit.DiagnosticsLevelScopeGroup) || clearScope != string(audit.DiagnosticsLevelScopeGroup) {
		t.Fatalf("audit scopes set=%q clear=%q", setScope, clearScope)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('diagnostics.levels.changed',$1,NULL,clock_timestamp(),'{"scope":"group","mutation":"set"}')`, owner.UserID); err == nil {
		t.Fatal("audit schema accepted group diagnostics event without a subject")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('diagnostics.levels.changed',$1,$2,clock_timestamp(),'{"scope":"groups","mutation":"set"}')`, owner.UserID, groupID); err == nil {
		t.Fatal("audit schema accepted an invalid diagnostics group scope")
	}
}

// #359 AC3: Admin edits diagnostics levels and Auditor reads them, at fleet,
// group and device scope, through the service's own capability checks.
func TestAdminSetsAndClearsDiagnosticsAtEveryScopeWhileAuditorOnlyReads(t *testing.T) {
	harness := startDiagnosticsSchema(t)
	ctx := context.Background()
	admin := seedDiagnosticsSession(ctx, t, harness, "admin")
	auditor := seedDiagnosticsSession(ctx, t, harness, "auditor")
	deviceID := seedDiagnosticsDevice(ctx, t, harness)
	groupID := seedDiagnosticsGroup(ctx, t, harness, admin.UserID, deviceID)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	fleetLevels := Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Info, RootHelper: agentdiagnostics.LevelV1Error}
	groupLevels := Levels{Daemon: agentdiagnostics.LevelV1Info, Containment: agentdiagnostics.LevelV1Debug, RootHelper: agentdiagnostics.LevelV1Info}
	deviceLevels := Levels{Daemon: agentdiagnostics.LevelV1Error, Containment: agentdiagnostics.LevelV1Error, RootHelper: agentdiagnostics.LevelV1Debug}

	if err := service.SetFleet(ctx, auditor, fleetLevels, 60); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor SetFleet() error = %v, want ErrForbidden", err)
	}
	if err := service.SetGroup(ctx, auditor, groupID, groupLevels, 60); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor SetGroup() error = %v, want ErrForbidden", err)
	}
	if err := service.SetDevice(ctx, auditor, deviceID, deviceLevels, 60); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor SetDevice() error = %v, want ErrForbidden", err)
	}

	if err := service.SetFleet(ctx, admin, fleetLevels, 60); err != nil {
		t.Fatalf("admin SetFleet() error = %v", err)
	}
	if err := service.SetGroup(ctx, admin, groupID, groupLevels, 60); err != nil {
		t.Fatalf("admin SetGroup() error = %v", err)
	}
	if err := service.SetDevice(ctx, admin, deviceID, deviceLevels, 60); err != nil {
		t.Fatalf("admin SetDevice() error = %v", err)
	}

	if got, err := service.Fleet(ctx, auditor); err != nil || got.Source != SourceFleet || got.Levels != fleetLevels {
		t.Fatalf("auditor Fleet() = %#v, %v; want the admin's fleet levels", got, err)
	}
	if got, err := service.Group(ctx, auditor, groupID); err != nil || got.Source != SourceGroup || got.Levels != groupLevels {
		t.Fatalf("auditor Group() = %#v, %v; want the admin's group levels", got, err)
	}
	if got, err := service.Device(ctx, auditor, deviceID); err != nil || got.Source != SourceDevice || got.Levels != deviceLevels {
		t.Fatalf("auditor Device() = %#v, %v; want the admin's device levels", got, err)
	}

	if err := service.ClearFleet(ctx, auditor); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor ClearFleet() error = %v, want ErrForbidden", err)
	}
	if err := service.ClearGroup(ctx, auditor, groupID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor ClearGroup() error = %v, want ErrForbidden", err)
	}
	if err := service.ClearDevice(ctx, auditor, deviceID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor ClearDevice() error = %v, want ErrForbidden", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceDevice, deviceLevels)

	if err := service.ClearDevice(ctx, admin, deviceID); err != nil {
		t.Fatalf("admin ClearDevice() error = %v", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceGroup, groupLevels)
	if err := service.ClearGroup(ctx, admin, groupID); err != nil {
		t.Fatalf("admin ClearGroup() error = %v", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceFleet, fleetLevels)
	if err := service.ClearFleet(ctx, admin); err != nil {
		t.Fatalf("admin ClearFleet() error = %v", err)
	}
	assertDiagnosticsConfiguration(ctx, t, service, deviceID, SourceDefault, Levels{Daemon: agentdiagnostics.DefaultLevelV1, Containment: agentdiagnostics.DefaultLevelV1, RootHelper: agentdiagnostics.DefaultLevelV1})

	var adminAudits, auditorAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE actor_user_id = $1), count(*) FILTER (WHERE actor_user_id = $2) FROM audit_events WHERE event_type = 'diagnostics.levels.changed'`, admin.UserID, auditor.UserID).Scan(&adminAudits, &auditorAudits); err != nil {
		t.Fatalf("count diagnostics audits: %v", err)
	}
	if adminAudits != 6 || auditorAudits != 0 {
		t.Fatalf("diagnostics audits admin=%d auditor=%d, want 6 and 0", adminAudits, auditorAudits)
	}
}

func assertDiagnosticsConfiguration(ctx context.Context, t *testing.T, service *Service, deviceID string, source Source, levels Levels) {
	t.Helper()
	got, err := service.Resolve(ctx, deviceID)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if got.Source != source || got.Levels != levels {
		t.Fatalf("Resolve() = source %q levels %#v, want %q %#v", got.Source, got.Levels, source, levels)
	}
}

func seedDiagnosticsOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	return seedDiagnosticsSession(ctx, t, harness, "owner")
}

// seedDiagnosticsSession seeds a freshly proved signed-in browser session for a
// preset role.
func seedDiagnosticsSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("diagnostics-browser-token-" + sessionID))
	csrf := sha256.Sum256([]byte("diagnostics-browser-csrf-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s: %v", role, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func mintDiagnosticsOIDCSession(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	ownerID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID); err != nil {
		t.Fatalf("seed OIDC diagnostics owner: %v", err)
	}
	identityID := testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), ownerID)
	tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin OIDC diagnostics session transaction: %v", err)
	}
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, ownerID, identityID, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("mint OIDC diagnostics session: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit OIDC diagnostics session: %v", err)
	}
	return minted.Session
}

func seedDiagnosticsDevice(ctx context.Context, t *testing.T, harness *testdb.Harness) string {
	t.Helper()
	deviceID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES ($1,$2,'test','active',clock_timestamp(),gen_random_uuid(),'macos','/opt/homebrew')`, deviceID, "diagnostics device "+deviceID); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	return deviceID
}

func seedDiagnosticsGroup(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, deviceID string) string {
	t.Helper()
	groupID := uuid.NewString()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin group seed: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES ($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, groupID, "diagnostics group "+groupID, ownerID); err != nil {
		t.Fatalf("seed group: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES ($1,1,$2,$3,$4,clock_timestamp())`, groupID, "diagnostics group "+groupID, make([]byte, 32), ownerID); err != nil {
		t.Fatalf("seed group revision: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans (group_id,added_revision,endpoint_id) VALUES ($1,1,$2)`, groupID, deviceID); err != nil {
		t.Fatalf("seed group membership: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit group seed: %v", err)
	}
	return groupID
}

func seedDiagnosticsGroupLevels(ctx context.Context, t *testing.T, harness *testdb.Harness, groupID, ownerID string, levels Levels, issuedAt, expiresAt time.Time) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_group_diagnostics_levels (group_id,daemon_level,containment_level,root_helper_level,issued_at,expires_at,set_by_user_id) VALUES ($1,$2,$3,$4,$5,$6,$7)`, groupID, string(levels.Daemon), string(levels.Containment), string(levels.RootHelper), issuedAt, expiresAt, ownerID); err != nil {
		t.Fatalf("seed group diagnostics levels: %v", err)
	}
}

func startDiagnosticsSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// Issue #84 AC8: a group-limited custom role holding diagnostics.manage and
// fleet.read manages diagnostic levels for covered devices and groups, is
// refused after a device moves out of the group, and cannot change fleet-wide
// diagnostic defaults (which remain global).
func TestCustomRoleDiagnosticsScopeAndGlobalDefaults(t *testing.T) {
	harness := startDiagnosticsSchema(t)
	ctx := context.Background()
	owner := seedDiagnosticsOwner(ctx, t, harness)
	deviceID := seedDiagnosticsDevice(ctx, t, harness)
	outsideID := seedDiagnosticsDevice(ctx, t, harness)
	groupID := seedDiagnosticsGroup(ctx, t, harness, owner.UserID, deviceID)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	levels := Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Info, RootHelper: agentdiagnostics.LevelV1Error}

	seedCustom := func(name string, limitGroup string) auth.Session {
		t.Helper()
		roleID, userID, sid := uuid.New(), uuid.New(), uuid.New()
		tok, csrf := sha256.Sum256([]byte("diag-t:"+sid.String())), sha256.Sum256([]byte("diag-c:"+sid.String()))
		if err := pgx.BeginFunc(ctx, harness.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, roleID, name+"-"+roleID.String()[:8], owner.UserID); err != nil {
				return err
			}
			for _, cap := range []authz.Capability{authz.FleetRead, authz.DiagnosticsManage} {
				if _, err := tx.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, string(cap)); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
				INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,$2,$3,false FROM person`, userID, string(authz.Custom), roleID); err != nil {
				return err
			}
			if limitGroup != "" {
				if _, err := tx.Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, userID, owner.UserID); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, userID, limitGroup); err != nil {
					return err
				}
			}
			_, err := tx.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sid, userID, tok[:], csrf[:])
			return err
		}); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(ctx, t, harness.MigrationPool(), sid)
		return auth.Session{ID: sid.String(), UserID: userID.String(), Scope: authz.GeneralSession}
	}

	scoped := seedCustom("Scoped diagnostics", groupID)
	fleetWide := seedCustom("Fleet diagnostics", "")

	// Positive in covered group and covered device; refused on outside device.
	if err := service.SetDevice(ctx, scoped, deviceID, levels, 60); err != nil {
		t.Fatalf("scoped SetDevice(covered) = %v", err)
	}
	if err := service.SetGroup(ctx, scoped, groupID, levels, 60); err != nil {
		t.Fatalf("scoped SetGroup(covered) = %v", err)
	}
	if err := service.SetDevice(ctx, scoped, outsideID, levels, 60); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped SetDevice(outside) = %v, want forbidden", err)
	}

	// Fleet diagnostic defaults remain global.
	if err := service.SetFleet(ctx, scoped, levels, 60); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped SetFleet = %v, want forbidden", err)
	}
	if err := service.ClearFleet(ctx, scoped); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped ClearFleet = %v, want forbidden", err)
	}
	if err := service.SetFleet(ctx, fleetWide, levels, 60); err != nil {
		t.Fatalf("fleetWide SetFleet = %v", err)
	}
	if err := service.ClearFleet(ctx, fleetWide); err != nil {
		t.Fatalf("fleetWide ClearFleet = %v", err)
	}

	// Moving the device out of the group refuses further writes.
	if err := pgx.BeginFunc(ctx, harness.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,2,1,'diagnostics group',$2,$3,clock_timestamp())`, groupID, make([]byte, 32), owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=2,updated_at=clock_timestamp() WHERE id=$1`, groupID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, groupID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.SetDevice(ctx, scoped, deviceID, levels, 60); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped SetDevice(after move out) = %v, want forbidden", err)
	}
	if err := service.ClearDevice(ctx, scoped, deviceID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped ClearDevice(after move out) = %v, want forbidden", err)
	}
}

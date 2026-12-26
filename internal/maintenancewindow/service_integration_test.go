package maintenancewindow

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCreateListAndEvaluateScopedWindowsAcrossDeviceZones(t *testing.T) {
	harness := startMaintenanceWindowSchema(t)
	ctx := context.Background()
	session := seedMaintenanceWindowSession(ctx, t, harness)
	london := seedMaintenanceWindowEndpoint(ctx, t, harness, session.UserID, "Europe/London")
	tokyo := seedMaintenanceWindowEndpoint(ctx, t, harness, session.UserID, "Asia/Tokyo")
	service := NewService(harness.ApplicationPool())

	weekly, err := service.Create(ctx, CreateInput{
		Session: session,
		Window: Window{
			Name: "Developer quiet hours", Kind: KindWeekly, TimeBasis: TimeBasisDeviceLocal,
			Weekdays: WeekdayMask(1 << time.Monday), StartMinute: 9 * 60, EndMinute: 17 * 60,
		},
		Scope: Scope{FleetWide: true},
	})
	if err != nil || weekly.ID == "" || !weekly.Scope.FleetWide || weekly.Kind != KindWeekly {
		t.Fatalf("Create(fleet weekly) = (%#v, %v)", weekly, err)
	}
	fixedStart := time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC)
	fixed, err := service.Create(ctx, CreateInput{
		Session: session,
		Window:  Window{Name: "Release freeze", Kind: KindOneOff, TimeBasis: TimeBasisFixed, FixedStart: fixedStart, FixedEnd: fixedStart.Add(time.Hour)},
		Scope:   Scope{FleetWide: true},
	})
	if err != nil || !fixed.FixedStart.Equal(fixedStart) || !fixed.FixedEnd.Equal(fixedStart.Add(time.Hour)) {
		t.Fatalf("Create(fixed one-off) = (%#v, %v)", fixed, err)
	}

	groupID := seedMaintenanceWindowGroup(ctx, t, harness, london)
	groupWindow, err := service.Create(ctx, CreateInput{
		Session: session,
		Window:  Window{Name: "London group quiet hours", Kind: KindWeekly, TimeBasis: TimeBasisFixed, FixedTimezone: "Europe/London", Weekdays: WeekdayMask(1 << time.Monday), StartMinute: 9 * 60, EndMinute: 17 * 60},
		Scope:   Scope{GroupIDs: []string{groupID}},
	})
	if err != nil || len(groupWindow.Scope.GroupIDs) != 1 || groupWindow.Scope.GroupIDs[0] != groupID {
		t.Fatalf("Create(group window) = (%#v, %v)", groupWindow, err)
	}

	list, err := service.List(ctx, session)
	if err != nil || len(list) != 3 || list[0].Name == "" || len(list[0].Scope.GroupIDs) > 1 {
		t.Fatalf("List() = (%#v, %v)", list, err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin evaluation: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := time.Date(2026, 8, 24, 8, 30, 0, 0, time.UTC)
	decision, err := service.EvaluateSubjectsInTx(ctx, tx, now, []string{london, tokyo})
	if err != nil {
		t.Fatalf("EvaluateSubjectsInTx() error = %v", err)
	}
	if !decision.Blocked || decision.SubjectID != london || decision.Reason != ReasonWindowBlocked || !decision.NextOpen.Equal(time.Date(2026, 8, 24, 16, 0, 0, 0, time.UTC)) {
		t.Fatalf("multi-zone decision = %#v", decision)
	}

	var auditCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM maintenance_window_audit WHERE action='created'`).Scan(&auditCount); err != nil || auditCount != 3 {
		t.Fatalf("creation audit count = %d, %v", auditCount, err)
	}
}

func TestCreateAndOverrideSchedulePersistAuditedEvidence(t *testing.T) {
	harness := startMaintenanceWindowSchema(t)
	ctx := context.Background()
	session := seedMaintenanceWindowSession(ctx, t, harness)
	service := NewService(harness.ApplicationPool())
	record, err := service.Create(ctx, CreateInput{
		Session: session,
		Window:  Window{Name: "Quarter close", Kind: KindWeekly, TimeBasis: TimeBasisDeviceLocal, Weekdays: WeekdayMask(1 << time.Friday), StartMinute: 17 * 60, EndMinute: 23 * 60},
		Scope:   Scope{FleetWide: true},
	})
	if err != nil || record.ID == "" {
		t.Fatalf("Create() = (%#v, %v)", record, err)
	}
	scheduleID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at)
		VALUES($1,$2,'homebrew-upgrade','formula','homebrew/core/tree',clock_timestamp(),clock_timestamp()+interval '1 hour','pending',clock_timestamp())`, scheduleID, session.UserID); err != nil {
		t.Fatalf("seed schedule: %v", err)
	}
	if err := service.OverrideSchedule(ctx, session, scheduleID, "override", "incident"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("weak confirmation error = %v", err)
	}
	if err := service.OverrideSchedule(ctx, session, scheduleID, OverrideConfirmation, "Active incident response"); err != nil {
		t.Fatalf("OverrideSchedule: %v", err)
	}
	if err := service.OverrideSchedule(ctx, session, scheduleID, OverrideConfirmation, "Active incident response"); err != nil {
		t.Fatalf("idempotent OverrideSchedule: %v", err)
	}
	var creates, overrides, stored int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE action='created' AND window_id=$1),
		count(*) FILTER (WHERE action='schedule-override' AND schedule_id=$2),
		(SELECT count(*) FROM operation_schedule_maintenance_overrides WHERE schedule_id=$2)
		FROM maintenance_window_audit`, record.ID, scheduleID).Scan(&creates, &overrides, &stored); err != nil || creates != 1 || overrides != 1 || stored != 1 {
		t.Fatalf("audit evidence = %d/%d/%d, %v", creates, overrides, stored, err)
	}
}

func TestEvaluateMissingDeviceTimezoneDefersSafely(t *testing.T) {
	harness := startMaintenanceWindowSchema(t)
	ctx := context.Background()
	session := seedMaintenanceWindowSession(ctx, t, harness)
	endpoint := seedMaintenanceWindowEndpoint(ctx, t, harness, session.UserID, "")
	service := NewService(harness.ApplicationPool())
	if _, err := service.Create(ctx, CreateInput{Session: session, Window: Window{Name: "Local-only window", Kind: KindWeekly, TimeBasis: TimeBasisDeviceLocal, Weekdays: WeekdayMask(1 << time.Monday), StartMinute: 0, EndMinute: 60}, Scope: Scope{FleetWide: true}}); err != nil {
		t.Fatalf("Create(): %v", err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin evaluation: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	decision, err := service.EvaluateSubjectsInTx(ctx, tx, time.Date(2026, 8, 24, 0, 30, 0, 0, time.UTC), []string{endpoint})
	if err != nil || !decision.Blocked || decision.Reason != ReasonTimezoneUnavailable || decision.NextOpen.IsZero() {
		t.Fatalf("missing-zone decision = (%#v, %v)", decision, err)
	}
}

func seedMaintenanceWindowSession(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	userID, sessionID, identityID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	testdb.SeedStartupBoundIdentity(ctx, t, harness.ApplicationPool(), identityID, userID)
	token, csrf := sha256.Sum256([]byte("token"+sessionID)), sha256.Sum256([]byte("csrf"+sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sessionID, userID, identityID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedMaintenanceWindowEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, timezone string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,1,clock_timestamp(),'macos','/opt/homebrew')`, id, id, ownerID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if timezone == "" {
		return id
	}
	observationID := uuid.New()
	collected := time.Date(2026, 8, 24, 7, 0, 0, 0, time.UTC)
	facts := map[string]any{"runtime": map[string]any{"timeZone": timezone}}
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("encode facts: %v", err)
	}
	digest := sha256.Sum256(raw)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,$3,$4,$5,$6::jsonb)`, observationID, id, collected, collected, digest[:], raw); err != nil {
		t.Fatalf("seed facts: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,$3,$4)`, id, observationID, collected, collected); err != nil {
		t.Fatalf("seed fact head: %v", err)
	}
	return id
}

func seedMaintenanceWindowGroup(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string) string {
	t.Helper()
	groupID := uuid.New()
	actor := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') ON CONFLICT (id) DO NOTHING RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatalf("seed group actor: %v", err)
	}
	digest := sha256.Sum256([]byte(groupID.String()))
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin group seed: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'London devices',1,$2,clock_timestamp(),clock_timestamp())`, groupID, actor); err != nil {
		t.Fatalf("seed group: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'London devices',$2,$3,clock_timestamp())`, groupID, digest[:], actor); err != nil {
		t.Fatalf("seed group revision: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, endpointID); err != nil {
		t.Fatalf("seed group membership: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit group seed: %v", err)
	}
	return groupID.String()
}

func startMaintenanceWindowSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		content, err := fs.ReadFile(os.DirFS("../../db/schema"), entry.Name())
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

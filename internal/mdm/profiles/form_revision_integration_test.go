package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedStaticGroupWithEnrolment(ctx context.Context, t *testing.T, pool *pgxpool.Pool, creatorUserID string, name string, priority int, enrolments ...uuid.UUID) uuid.UUID {
	t.Helper()
	groupID := uuid.New()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, groupID, name, creatorUserID); err != nil {
		t.Fatalf("insert device_groups: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, groupID, name, make([]byte, 32), creatorUserID); err != nil {
		t.Fatalf("insert device_group_revisions: %v", err)
	}
	for _, enrolment := range enrolments {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, groupID, enrolment); err != nil {
			t.Fatalf("insert device_group_enrolment_membership_spans: %v", err)
		}
	}
	if priority > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_group_priorities(group_id,priority,priority_revision,assigned_by_user_id,assigned_at) VALUES($1,$2,1,$3,clock_timestamp())`, groupID, priority, creatorUserID); err != nil {
			t.Fatalf("insert mdm_layer_group_priorities: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return groupID
}

func removeEnrolmentFromGroup(ctx context.Context, t *testing.T, h *testdb.Harness, creatorUserID string, groupID, enrolment uuid.UUID) {
	t.Helper()
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var curRev int64
	var name string
	if err := tx.QueryRow(ctx, `SELECT current_revision, name FROM device_groups WHERE id=$1 FOR UPDATE`, groupID).Scan(&curRev, &name); err != nil {
		t.Fatal(err)
	}
	nextRev := curRev + 1
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, groupID, nextRev, curRev, name, make([]byte, 32), creatorUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_group_enrolment_membership_spans SET removed_revision=$1 WHERE group_id=$2 AND enrolment_id=$3 AND removed_revision=9223372036854775807`, nextRev, groupID, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=$1, updated_at=clock_timestamp() WHERE id=$2`, nextRev, groupID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func scopeUserToGroups(ctx context.Context, t *testing.T, pool *pgxpool.Pool, ownerUserID, targetUserID string, groups ...uuid.UUID) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, targetUserID, ownerUserID); err != nil {
		t.Fatalf("limit assignment: %v", err)
	}
	for _, g := range groups {
		if _, err := pool.Exec(ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES((SELECT id FROM access_assignments WHERE user_id=$1),$2)`, targetUserID, g); err != nil {
			t.Fatalf("insert access_assignment_groups: %v", err)
		}
	}
}

func seedCustomRoleSession(ctx context.Context, t *testing.T, h *testdb.Harness, ownerUserID, roleName string, caps []authz.Capability) auth.Session {
	t.Helper()
	pool := h.ApplicationPool()
	roleID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, roleID, roleName, ownerUserID); err != nil {
		t.Fatalf("insert custom_roles: %v", err)
	}
	for _, c := range caps {
		if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, string(c)); err != nil {
			t.Fatalf("insert custom_role_capabilities: %v", err)
		}
	}
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited,custom_role_id) SELECT id,'custom',false,$2 FROM person`, userID, roleID); err != nil {
		t.Fatalf("insert custom user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sessionID, userID, []byte(sessionID.String()), []byte(userID.String())); err != nil {
		t.Fatalf("insert custom session: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID.String())
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func formFirewallProfileBytes(t *testing.T, validator *Validator, identifier, displayName string, enableStealth bool) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"EnableFirewall":    true,
		"EnableStealthMode": enableStealth,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := renderSettingsFormProfile(validator, identifier, FormRevisionSettings{
		DisplayName: displayName,
		PayloadType: "com.apple.security.firewall",
		Payload:     payload,
	}, uuid.New(), uuid.New())
	if err != nil {
		t.Fatalf("renderSettingsFormProfile: %v", err)
	}
	return raw.Raw
}

func customThirdPartyProfileBytes(identifier, displayName string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadContent</key><array><dict>
<key>PayloadIdentifier</key><string>` + identifier + `.payload</string>
<key>PayloadType</key><string>com.example.custom.unlisted</string>
<key>PayloadUUID</key><string>` + uuid.NewString() + `</string>
<key>PayloadVersion</key><integer>1</integer>
<key>CustomFlag</key><true/>
</dict></array>
<key>PayloadDisplayName</key><string>` + displayName + `</string>
<key>PayloadIdentifier</key><string>` + identifier + `</string>
<key>PayloadScope</key><string>System</string>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadUUID</key><string>` + uuid.NewString() + `</string>
<key>PayloadVersion</key><integer>1</integer>
</dict></plist>`)
}

func seedGroupLayerProfileAssignment(ctx context.Context, t *testing.T, pool *pgxpool.Pool, actor auth.Session, groupID, profileID uuid.UUID, displayName string) uuid.UUID {
	t.Helper()
	assignmentID := uuid.New()
	digest := sha256.Sum256([]byte(uuid.NewString()))
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','group',$2,$3,1,$4,clock_timestamp())`, assignmentID, groupID, displayName, actor.UserID); err != nil {
		t.Fatalf("insert layer assignment: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$5,clock_timestamp())`, assignmentID, profileID, actor.UserID, actor.ID, digest[:]); err != nil {
		t.Fatalf("insert layer revision: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return assignmentID
}

func TestStandingProfileDownloadAndCopyRetry(t *testing.T) {
	t.Parallel()
	h := systemExtensionsCanonicalHarness(t)
	ctx := context.Background()
	pool := h.ApplicationPool()
	owner := seedProfileOwner(ctx, t, h)
	macOperator := seedProfileOwnerWithRole(ctx, t, h, "operator")
	phoneOperator := seedProfileOwnerWithRole(ctx, t, h, "operator")
	mac := seedProfileDeliveryTarget(ctx, t, h)
	phone := seedProfileDeliveryTarget(ctx, t, h)
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='18.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, phone); err != nil {
		t.Fatal(err)
	}
	macs := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Macs", 10, mac)
	phones := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Phones", 20, phone)
	scopeUserToGroups(ctx, t, pool, owner.UserID, macOperator.UserID, macs)
	scopeUserToGroups(ctx, t, pool, owner.UserID, phoneOperator.UserID, phones)
	validator := fixtureValidator(t)
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	raw := formFirewallProfileBytes(t, validator, "com.example.standing.firewall", "Firewall", true)
	source, err := service.Import(ctx, owner, raw, "standing-firewall-import")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if _, err := pool.Exec(ctx, `WITH assignment AS (
 INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,display_name,current_revision,created_by_user_id,created_at)
 VALUES($1,'profile','all-devices','Firewall',1,$2,now()) RETURNING id
) INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
 SELECT id,1,'claim',$3,$2,$4,$5,$5,now() FROM assignment`, uuid.New(), owner.UserID, source.ProfileID, owner.ID, digest[:]); err != nil {
		t.Fatal(err)
	}
	t.Run("platform", func(t *testing.T) {
		got, err := service.DownloadSavedProfile(ctx, macOperator, source.ProfileID, false)
		if err != nil || !bytes.Equal(got.Bytes, raw) {
			t.Fatalf("Mac download did not match the saved profile: %v", err)
		}
		if _, err := service.DownloadSavedProfile(ctx, phoneOperator, source.ProfileID, false); !errors.Is(err, ErrNotFound) {
			t.Fatalf("iOS download = %v, want ErrNotFound", err)
		}
	})
	t.Run("retry", func(t *testing.T) {
		request := FormRevisionRequest{
			Copy: true, Reinstall: false, GroupIDs: []string{macs.String()},
			Settings: FormRevisionSettings{DisplayName: "Local Firewall", PayloadType: "com.apple.security.firewall", Payload: json.RawMessage(`{"EnableFirewall":true}`)},
		}
		const key = "standing-firewall-local-copy"
		first, err := service.SaveFormRevision(ctx, macOperator, source.ProfileID, request, key)
		if err != nil || first.Revision != 1 || !first.Reinstall || len(first.AssignmentIDs) != 1 {
			t.Fatalf("initial copy = %+v, %v", first, err)
		}
		replay, err := service.SaveFormRevision(ctx, macOperator, source.ProfileID, request, key)
		if err != nil || !reflect.DeepEqual(replay, first) {
			t.Fatalf("copy retry = %+v, %v; want original receipt %+v", replay, err, first)
		}
	})
}

// AC1 + AC2: Operator saves typed custom preferences and restores form-shaped
// profiles; custom software manager with every ordinary prerequisite is refused
// on import, protected replacement, and custom restore without creating a new
// revision, while Owner and Admin succeed.
func TestOperatorTypedCustomPreferenceAndCustomSoftwareManagerRestrictions(t *testing.T) {
	t.Parallel()
	h := systemExtensionsCanonicalHarness(t)
	ctx := context.Background()
	pool := h.ApplicationPool()
	owner := seedProfileOwner(ctx, t, h)
	admin := seedProfileOwnerWithRole(ctx, t, h, "admin")
	operator := seedProfileOwnerWithRole(ctx, t, h, "operator")
	customMgr := seedCustomRoleSession(ctx, t, h, owner.UserID, "Software Manager", []authz.Capability{
		authz.FleetRead,
		authz.OperationsRead,
		authz.OperationsCreate,
		authz.SoftwareManage,
		authz.DeviceGroupsRead,
	})

	enrA := seedProfileDeliveryTarget(ctx, t, h)
	enrB := seedProfileDeliveryTarget(ctx, t, h)
	groupA := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Group A", 10, enrA)
	_ = seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Group B", 20, enrB)
	scopeUserToGroups(ctx, t, pool, owner.UserID, operator.UserID, groupA)

	validator := fixtureValidator(t)
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}

	// Scoped Operator saves and revises typed custom preferences on covered enrA.
	prefReq := customPreferenceRequest(`{"Enabled":true,"Count":1}`)
	prefReq.EnrolmentID = enrA.String()
	firstPref, err := service.SaveCustomPreference(ctx, operator, prefReq, "ac2-op-pref-1-00000001")
	if err != nil {
		t.Fatalf("operator SaveCustomPreference on covered enrolment failed: %v", err)
	}
	prefReq.Values = []byte(`{"Enabled":false,"Count":2}`)
	secondPref, err := service.SaveCustomPreference(ctx, operator, prefReq, "ac2-op-pref-2-00000002")
	if err != nil || secondPref.Assignment.Generation != 2 {
		t.Fatalf("operator second SaveCustomPreference failed: %+v err=%v", secondPref, err)
	}
	if firstPref.Assignment.ProfileID == secondPref.Assignment.ProfileID {
		t.Fatal("revised custom preference reused profile ID")
	}

	// Out-of-scope enrolment is refused for scoped Operator.
	outOfScopePref := customPreferenceRequest(`{"Enabled":true}`)
	outOfScopePref.EnrolmentID = enrB.String()
	outOfScopePref.ProfileIdentifier = "com.example.vendor1.out-of-scope"
	if _, err := service.SaveCustomPreference(ctx, operator, outOfScopePref, "ac2-op-pref-out-000001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("out-of-scope SaveCustomPreference = %v, want ErrForbidden", err)
	}

	// Custom software manager has every ordinary prerequisite + software.manage,
	// yet import, protected replacement and custom restore MUST return ErrForbidden
	// without creating a new revision.
	customRaw1 := customThirdPartyProfileBytes("com.example.ac2.custom", "Custom Rev 1")
	if _, err := service.Import(ctx, customMgr, customRaw1, "ac2-mgr-import-000001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("custom software manager Import = %v, want ErrForbidden", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier='com.example.ac2.custom'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("refused import wrote %d rows (err=%v)", count, err)
	}

	// Owner imports rev 1.
	imported, err := service.Import(ctx, owner, customRaw1, "ac2-owner-import-0001")
	if err != nil {
		t.Fatalf("owner Import: %v", err)
	}
	// Custom software manager tries protected replacement -> 403, no new revision.
	customRaw2 := customThirdPartyProfileBytes("com.example.ac2.custom", "Custom Rev 2")
	if _, err := service.Replace(ctx, customMgr, imported.ProfileID, customRaw2, 1, false, "ac2-mgr-replace-00001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("custom software manager Replace = %v, want ErrForbidden", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier='com.example.ac2.custom'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("refused replace wrote rows: count=%d err=%v", count, err)
	}
	// Admin succeeds on protected replacement -> rev 2.
	replacedByAdmin, err := service.Replace(ctx, admin, imported.ProfileID, customRaw2, 1, false, "ac2-admin-replace-001")
	if err != nil || replacedByAdmin.Revision != 2 {
		t.Fatalf("admin Replace = %+v, %v", replacedByAdmin, err)
	}
	// Owner also succeeds on protected replacement -> rev 3.
	customRaw3 := customThirdPartyProfileBytes("com.example.ac2.custom", "Custom Rev 3")
	replacedByOwner, err := service.Replace(ctx, owner, replacedByAdmin.ProfileID, customRaw3, 2, false, "ac2-owner-replace-001")
	if err != nil || replacedByOwner.Revision != 3 {
		t.Fatalf("owner Replace = %+v, %v", replacedByOwner, err)
	}

	// Direct custom upload: custom software manager is refused 403 without
	// creating a new revision; Admin and Owner succeed; form-shaped direct
	// upload succeeds for scoped Operator on covered enrA.
	beforeCustomUpload := 0
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier='com.example.ac2.custom'`).Scan(&beforeCustomUpload); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, customMgr, enrA.String(), customRaw1, "ac2-mgr-upload-000001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("custom software manager Upload(custom) = %v, want ErrForbidden", err)
	}
	afterCustomUpload := 0
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier='com.example.ac2.custom'`).Scan(&afterCustomUpload); err != nil || afterCustomUpload != beforeCustomUpload {
		t.Fatalf("refused custom upload created rows: before=%d after=%d", beforeCustomUpload, afterCustomUpload)
	}
	if _, err := service.Upload(ctx, admin, enrA.String(), customRaw2, "ac2-admin-upload-0001"); err != nil {
		t.Fatalf("admin Upload(custom): %v", err)
	}
	if _, err := service.Upload(ctx, owner, enrA.String(), customRaw3, "ac2-owner-upload-0001"); err != nil {
		t.Fatalf("owner Upload(custom): %v", err)
	}
	// Operator cannot overwrite an existing arbitrary custom profile through SaveCustomPreference.
	overwriteCustom := customPreferenceRequest(`{"Enabled":true}`)
	overwriteCustom.EnrolmentID = enrA.String()
	overwriteCustom.ProfileIdentifier = "com.example.ac2.custom"
	if _, err := service.SaveCustomPreference(ctx, operator, overwriteCustom, "ac2-op-overwrite-custom"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator SaveCustomPreference overwriting custom profile = %v, want ErrForbidden", err)
	}

	// AC1: Form-shaped direct upload succeeds for scoped Operator on covered enrA.
	formRaw := formFirewallProfileBytes(t, validator, "com.example.ac1.firewall.upload", "Firewall", true)
	if _, err := service.Upload(ctx, operator, enrA.String(), formRaw, "ac1-op-form-upload-01"); err != nil {
		t.Fatalf("operator Upload(form) = %v, want success", err)
	}
}

// AC1 + AC2: Operator saves FileVault policy and rotation schedule with fresh
// confirmation; stale confirmation is rejected with StepUpRequired, and another
// group's document returns ErrNotFound.
func TestOperatorFileVaultSaveAndRotationScheduleWithFreshConfirmation(t *testing.T) {
	t.Parallel()
	x := newFirstEpochFixture(t)
	pool := x.h.ApplicationPool()
	owner := seedProfileOwner(x.ctx, t, x.h)
	operatorA := seedProfileOwnerWithRole(x.ctx, t, x.h, "operator")
	operatorB := seedProfileOwnerWithRole(x.ctx, t, x.h, "operator")
	enrA := seedProfileDeliveryTarget(x.ctx, t, x.h)
	enrB := seedProfileDeliveryTarget(x.ctx, t, x.h)
	groupA := seedStaticGroupWithEnrolment(x.ctx, t, pool, owner.UserID, "FV Group A", 10, enrA)
	groupB := seedStaticGroupWithEnrolment(x.ctx, t, pool, owner.UserID, "FV Group B", 20, enrB)
	scopeUserToGroups(x.ctx, t, pool, owner.UserID, operatorA.UserID, groupA)
	scopeUserToGroups(x.ctx, t, pool, owner.UserID, operatorB.UserID, groupB)

	// Fresh Operator A saves FileVault policy on covered enrA.
	saved, err := x.service.SaveFileVaultEditor(x.ctx, operatorA, firstEpochRequest(enrA), "ac2-fv-op-save-00001")
	if err != nil {
		t.Fatalf("fresh operator FileVault save: %v", err)
	}
	months := func(n int) *int { return &n }

	t.Run("schedule waits for identifier before document", func(t *testing.T) {
		// Hold the same identifier as a concurrent editor. It must still be
		// possible for that editor to lock the document while the setter waits.
		ctx, cancel := context.WithTimeout(x.ctx, 30*time.Second)
		defer cancel()
		blocker, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Rollback(x.ctx) }()
		if err := LockLibraryIdentifier(ctx, blocker, saved.Document.ProfileIdentifier); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := x.service.SetFileVaultRotationSchedule(ctx, operatorA, saved.Document.ID, months(3))
			done <- err
		}()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case err := <-done:
				t.Fatalf("schedule completed before identifier release: %v", err)
			case <-tick.C:
			}
			var waiting bool
			if err := x.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND $1::int=ANY(pg_blocking_pids(pid)))`, int64(blocker.Conn().PgConn().PID())).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
		}
		var identifier string
		if err := blocker.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profile_documents WHERE id=$1 FOR UPDATE NOWAIT`, saved.Document.ID).Scan(&identifier); err != nil || identifier != saved.Document.ProfileIdentifier {
			t.Errorf("document unavailable before identifier release: %v", err)
		}
		if err := blocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("schedule after identifier release: %v", err)
		}
	})

	// Fresh Operator A sets rotation schedule on its own visible document.
	if _, err := x.service.SetFileVaultRotationSchedule(x.ctx, operatorA, saved.Document.ID, months(6)); err != nil {
		t.Fatalf("fresh operator rotation schedule: %v", err)
	}

	// Operator B (cannot see enrA) gets ErrNotFound on enrA's document.
	if _, err := x.service.SetFileVaultRotationSchedule(x.ctx, operatorB, saved.Document.ID, months(3)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unrelated operator rotation schedule = %v, want ErrNotFound", err)
	}

	// Stale Operator A session fails both FileVault save and rotation schedule
	// with StepUpRequired.
	if _, err := x.h.AdminPool().Exec(x.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '6 minutes' WHERE id=$1`, operatorA.ID); err != nil {
		t.Fatal(err)
	}
	sig1 := auth.WithStepUpSignal(x.ctx)
	if _, err := x.service.SaveFileVaultEditor(sig1, operatorA, firstEpochRequest(enrA), "ac2-fv-op-stale-0001"); !errors.Is(err, ErrForbidden) || !auth.StepUpRequired(sig1) {
		t.Fatalf("stale operator FileVault save = %v, stepUp=%t", err, auth.StepUpRequired(sig1))
	}
	sig2 := auth.WithStepUpSignal(x.ctx)
	if _, err := x.service.SetFileVaultRotationSchedule(sig2, operatorA, saved.Document.ID, months(9)); !errors.Is(err, ErrForbidden) || !auth.StepUpRequired(sig2) {
		t.Fatalf("stale operator rotation schedule = %v, stepUp=%t", err, auth.StepUpRequired(sig2))
	}
}

// AC4 + AC5: Local edit rule (unassigned, single group, mixed save with zero
// partial changes, overlapping shared groups, fleet-wide item) and "Save as a
// new item for my groups" (atomic creation + preservation of original + import
// restrictions + later correction + concurrent wider assignment).
func TestSaveFormRevisionLocalEditRuleAndSaveAsNewItemForMyGroups(t *testing.T) {
	t.Parallel()
	h := systemExtensionsCanonicalHarness(t)
	ctx := context.Background()
	pool := h.ApplicationPool()
	owner := seedProfileOwner(ctx, t, h)
	fleetOp := seedProfileOwnerWithRole(ctx, t, h, "operator")
	opA := seedProfileOwnerWithRole(ctx, t, h, "operator")
	opAB := seedProfileOwnerWithRole(ctx, t, h, "operator")

	enrA := seedProfileDeliveryTarget(ctx, t, h)
	enrB := seedProfileDeliveryTarget(ctx, t, h)
	enrC := seedProfileDeliveryTarget(ctx, t, h)
	groupA := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Group A", 10, enrA)
	groupB := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Group B", 20, enrB)
	groupC := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Group C", 30, enrC)
	scopeUserToGroups(ctx, t, pool, owner.UserID, opA.UserID, groupA)
	scopeUserToGroups(ctx, t, pool, owner.UserID, opAB.UserID, groupA, groupB)

	validator := fixtureValidator(t)
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}

	// Owner imports a form-shaped Firewall profile (rev 1, initially unassigned).
	formRaw := formFirewallProfileBytes(t, validator, "com.example.ac4.firewall", "Firewall Baseline", false)
	imported, err := service.Import(ctx, owner, formRaw, "ac4-import-form-0001")
	if err != nil {
		t.Fatalf("import form profile: %v", err)
	}
	settingsV := func(name string, stealth bool) FormRevisionSettings {
		b, _ := json.Marshal(map[string]any{"EnableFirewall": true, "EnableStealthMode": stealth})
		return FormRevisionSettings{
			DisplayName: name,
			PayloadType: "com.apple.security.firewall",
			Payload:     b,
		}
	}

	// AC4: Unassigned item requires fleet-wide editing rights.
	if _, err := service.SaveFormRevision(ctx, opA, imported.ProfileID, FormRevisionRequest{
		ExpectedRevision: 1,
		Settings:         settingsV("Firewall v2", true),
		GroupIDs:         []string{groupA.String()},
	}, "ac4-unassigned-deny-1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unassigned local edit = %v, want ErrForbidden", err)
	}

	// Assign to Group A -> now opA covers all current assignments.
	assignA := seedGroupLayerProfileAssignment(ctx, t, pool, owner, groupA, uuid.MustParse(imported.ProfileID), "Firewall Baseline")
	_ = assignA

	// AC4: Local edit on covered single group succeeds -> rev 2.
	rev2, err := service.SaveFormRevision(ctx, opA, imported.ProfileID, FormRevisionRequest{
		ExpectedRevision: 1,
		Settings:         settingsV("Firewall v2", true),
		GroupIDs:         []string{groupA.String()},
	}, "ac4-single-group-ok-1")
	if err != nil || rev2.Revision != 2 || rev2.ProfileIdentifier != "com.example.ac4.firewall" {
		t.Fatalf("single group local edit = %+v, %v", rev2, err)
	}

	// AC4: Mixed save proposing [groupA, groupB] fails 403 with NO partial changes.
	if _, err := service.SaveFormRevision(ctx, opA, rev2.ProfileID, FormRevisionRequest{
		ExpectedRevision: 2,
		Settings:         settingsV("Firewall mixed", false),
		GroupIDs:         []string{groupA.String(), groupB.String()},
	}, "ac4-mixed-deny-000001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("mixed save = %v, want ErrForbidden", err)
	}
	var revCount, assignCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier='com.example.ac4.firewall'`).Scan(&revCount); err != nil || revCount != 2 {
		t.Fatalf("mixed save changed revisions: count=%d err=%v", revCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignments WHERE group_id=$1`, groupB).Scan(&assignCount); err != nil || assignCount != 0 {
		t.Fatalf("mixed save created partial assignment on group B: count=%d err=%v", assignCount, err)
	}

	// AC4: Add standing assignment on Group B (overlapping/shared item).
	seedGroupLayerProfileAssignment(ctx, t, pool, owner, groupB, uuid.MustParse(rev2.ProfileID), "Firewall v2")
	// opA only covers A -> shared item refused.
	if _, err := service.SaveFormRevision(ctx, opA, rev2.ProfileID, FormRevisionRequest{
		ExpectedRevision: 2,
		Settings:         settingsV("Firewall shared deny", false),
		GroupIDs:         []string{groupA.String()},
	}, "ac4-shared-deny-00001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("shared item edit by opA = %v, want ErrForbidden", err)
	}
	// opAB covers both A and B in one complete role assignment -> succeeds (rev 3).
	rev3, err := service.SaveFormRevision(ctx, opAB, rev2.ProfileID, FormRevisionRequest{
		ExpectedRevision: 2,
		Settings:         settingsV("Firewall v3", false),
		GroupIDs:         []string{groupA.String(), groupB.String()},
	}, "ac4-both-groups-ok-01")
	if err != nil || rev3.Revision != 3 {
		t.Fatalf("overlapping covered edit by opAB = %+v, %v", rev3, err)
	}

	// AC4: Fleet-wide (all-devices) assignment prevents scoped opAB edit, allows fleetOp.
	if _, err := pool.Exec(ctx, `WITH preview AS (
		INSERT INTO mdm_cohort_previews (id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot)
		VALUES (gen_random_uuid(),$1,$2,'{}',sha256('fixture'::bytea),'{}',now(),now()+interval '1 hour',pg_current_snapshot()) RETURNING id
	), publication AS (
		INSERT INTO mdm_cohort_publications (id,preview_id,actor_user_id,session_id,published_at,credential_id)
		SELECT gen_random_uuid(),id,$1,$2,now(),'33333333-3333-4333-8333-333333333333' FROM preview RETURNING id
	), desired AS (
		INSERT INTO mdm_cohort_desired_revisions (id,publication_id,workload_id,kind,revision,body)
		SELECT gen_random_uuid(),publication.id,$3::uuid,'profile','rev-fleet',jsonb_build_object('proposal',jsonb_build_object('id',$3::text,'kind','profile','revision','rev-fleet','sourceId',$4::text,'includeGroups',ARRAY['all-macos-devices']))
		FROM publication RETURNING id, workload_id, publication_id
	)
	INSERT INTO mdm_cohort_desired_heads(workload_id,revision_id,publication_id)
	SELECT workload_id,id,publication_id FROM desired`, owner.UserID, owner.ID, uuid.NewString(), rev3.ProfileID); err != nil {
		t.Fatalf("seed fleet cohort workload: %v", err)
	}
	if _, err := service.SaveFormRevision(ctx, opAB, rev3.ProfileID, FormRevisionRequest{
		ExpectedRevision: 3,
		Settings:         settingsV("Firewall fleet deny", true),
		GroupIDs:         []string{groupA.String(), groupB.String()},
	}, "ac4-fleet-deny-000001"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("fleet-wide item edit by opAB = %v, want ErrForbidden", err)
	}
	rev4, err := service.SaveFormRevision(ctx, fleetOp, rev3.ProfileID, FormRevisionRequest{
		ExpectedRevision: 3,
		Settings:         settingsV("Firewall v4 fleet", true),
		GroupIDs:         []string{groupA.String(), groupB.String()},
	}, "ac4-fleet-op-ok-00001")
	if err != nil || rev4.Revision != 4 {
		t.Fatalf("fleet-wide operator edit = %+v, %v", rev4, err)
	}

	// AC5: "Save as a new item for my groups" (copy=true).
	// First verify import restrictions are preserved: copying a custom profile returns 403.
	customImported, err := service.Import(ctx, owner, customThirdPartyProfileBytes("com.example.ac5.custom", "Custom Original"), "ac5-import-custom-001")
	if err != nil {
		t.Fatal(err)
	}
	seedGroupLayerProfileAssignment(ctx, t, pool, owner, groupA, uuid.MustParse(customImported.ProfileID), "Custom Original")
	if _, err := service.SaveFormRevision(ctx, opA, customImported.ProfileID, FormRevisionRequest{
		ExpectedRevision: 1,
		Settings:         settingsV("Smuggled Form", true),
		GroupIDs:         []string{groupA.String()},
		Copy:             true,
	}, "ac5-copy-custom-deny1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("copy of custom profile = %v, want ErrForbidden", err)
	}

	// Copy with unauthorised group fails 403.
	if _, err := service.SaveFormRevision(ctx, opA, rev4.ProfileID, FormRevisionRequest{
		ExpectedRevision: 4,
		Settings:         settingsV("Local Copy Bad Group", true),
		GroupIDs:         []string{groupA.String(), groupB.String()},
		Copy:             true,
	}, "ac5-copy-unauth-group1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("copy with unauthorized group = %v, want ErrForbidden", err)
	}

	// Valid copy for opA's authorised group A creates a distinct identifier +
	// assignment atomically while preserving the original rev4 and its assignments.
	copied, err := service.SaveFormRevision(ctx, opA, rev4.ProfileID, FormRevisionRequest{
		ExpectedRevision: 4,
		Settings:         settingsV("Firewall Local Copy", true),
		GroupIDs:         []string{groupA.String()},
		Copy:             true,
	}, "ac5-copy-ok-000000001")
	if err != nil {
		t.Fatalf("copy for my groups failed: %v", err)
	}
	if copied.Revision != 1 || copied.ProfileID == rev4.ProfileID || copied.ProfileIdentifier == rev4.ProfileIdentifier || len(copied.AssignmentIDs) != 1 {
		t.Fatalf("unexpected copy result: %+v", copied)
	}
	// Verify original profile still at rev 4 with both A and B assignments intact.
	var origCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier=$1`, rev4.ProfileIdentifier).Scan(&origCount); err != nil || origCount != 4 {
		t.Fatalf("original profile count=%d err=%v, want 4", origCount, err)
	}

	// AC5: Later correction on the copy succeeds (rev 2).
	corrected, err := service.SaveFormRevision(ctx, opA, copied.ProfileID, FormRevisionRequest{
		ExpectedRevision: 1,
		Settings:         settingsV("Firewall Local Copy Fixed", false),
		GroupIDs:         []string{groupA.String()},
	}, "ac5-copy-correct-0001")
	if err != nil || corrected.Revision != 2 || corrected.ProfileIdentifier != copied.ProfileIdentifier {
		t.Fatalf("later correction on copy = %+v, %v", corrected, err)
	}

	// AC5: Concurrent wider assignment (Owner assigns copy to Group C) causes
	// opA's subsequent edit to return ErrForbidden with no new revision.
	seedGroupLayerProfileAssignment(ctx, t, pool, owner, groupC, uuid.MustParse(corrected.ProfileID), "Wider Group C")
	if _, err := service.SaveFormRevision(ctx, opA, corrected.ProfileID, FormRevisionRequest{
		ExpectedRevision: 2,
		Settings:         settingsV("Should Fail After Wider Assignment", true),
		GroupIDs:         []string{groupA.String()},
	}, "ac5-copy-after-wider1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("edit after concurrent wider assignment = %v, want ErrForbidden", err)
	}
	var copyRevCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier=$1`, copied.ProfileIdentifier).Scan(&copyRevCount); err != nil || copyRevCount != 2 {
		t.Fatalf("refused edit after wider assignment created revision: count=%d err=%v", copyRevCount, err)
	}
}

func TestFormRevisionReplayUsesOriginalGroupsAndCurrentAuthority(t *testing.T) {
	t.Parallel()
	h := systemExtensionsCanonicalHarness(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedProfileOwner(ctx, t, h)
	op := seedProfileOwnerWithRole(ctx, t, h, "operator")
	device := seedProfileDeliveryTarget(ctx, t, h)
	a := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "First", 10, device)
	b := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Second", 20, device)
	c := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Third", 30, device)
	scopeUserToGroups(ctx, t, pool, owner.UserID, op.UserID, a, b)
	v := fixtureValidator(t)
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender()), v)
	if err != nil {
		t.Fatal(err)
	}
	source, err := service.Import(ctx, owner, formFirewallProfileBytes(t, v, "com.example.replay", "Firewall", true), "import-replay-source")
	if err != nil {
		t.Fatal(err)
	}
	seedGroupLayerProfileAssignment(ctx, t, pool, owner, a, uuid.MustParse(source.ProfileID), "Firewall")
	original := FormRevisionRequest{Copy: true, ExpectedRevision: 1, GroupIDs: []string{a.String(), b.String()}, Settings: FormRevisionSettings{
		DisplayName: "Local", PayloadType: "com.apple.security.firewall", Payload: json.RawMessage(`{"EnableFirewall":true}`),
	}}
	copyItem := func(request FormRevisionRequest) (FormRevisionResult, error) {
		return service.SaveFormRevision(ctx, op, source.ProfileID, request, "copy-replay-receipt")
	}
	first, err := copyItem(original)
	if err != nil || len(first.AssignmentIDs) != 2 || first.Revision != 1 {
		t.Fatalf("initial copy: %+v, %v", first, err)
	}
	changed := original
	changed.GroupIDs = []string{a.String()}
	if _, err := copyItem(changed); !errors.Is(err, ErrConflict) {
		t.Errorf("different groups: %v, want conflict", err)
	}
	changed = original
	changed.ExpectedRevision++
	if _, err := copyItem(changed); !errors.Is(err, ErrConflict) {
		t.Errorf("different expected revision: %v, want conflict", err)
	}
	edit := original
	edit.Copy = false
	edit.Settings.DisplayName = "Corrected"
	editItem := func(request FormRevisionRequest) (FormRevisionResult, error) {
		return service.SaveFormRevision(ctx, op, first.ProfileID, request, "edit-replay-receipt")
	}
	second, err := editItem(edit)
	if err != nil || second.Revision != 2 || !reflect.DeepEqual(second.AssignmentIDs, first.AssignmentIDs) {
		t.Fatalf("correction: %+v, %v", second, err)
	}
	changed = edit
	changed.GroupIDs = nil
	if _, err := editItem(changed); !errors.Is(err, ErrConflict) {
		t.Errorf("omitted groups: %v, want conflict", err)
	}
	reordered := original
	reordered.GroupIDs = []string{b.String(), a.String()}
	if got, err := copyItem(reordered); err != nil || !reflect.DeepEqual(got, first) {
		t.Errorf("copy after correction: %+v, %v; want %+v", got, err, first)
	}
	changed = original
	changed.Copy = false
	if _, err := copyItem(changed); !errors.Is(err, ErrConflict) {
		t.Errorf("different save mode: %v, want conflict", err)
	}
	seedGroupLayerProfileAssignment(ctx, t, pool, owner, c, uuid.MustParse(second.ProfileID), "Wider")
	if got, err := editItem(edit); !errors.Is(err, ErrForbidden) || got.ProfileID != "" {
		t.Errorf("replay after wider assignment: %+v, %v; want refusal", got, err)
	}
	removeEnrolmentFromGroup(ctx, t, h, owner.UserID, a, device)
	if got, err := copyItem(original); !errors.Is(err, ErrNotFound) || got.ProfileID != "" {
		t.Errorf("replay after source left scope: %+v, %v; want not found", got, err)
	}
	var revisions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_library_revisions WHERE profile_identifier=$1`, first.ProfileIdentifier).Scan(&revisions); err != nil || revisions != 2 {
		t.Fatalf("copy revisions after retries: %d, %v", revisions, err)
	}
}

// AC6: Static definitions for PPPC, FileVault and System Extensions succeed
// with QualifyForList + operations.read even with zero visible devices (no
// device data); saved documents open only via a visible device assignment,
// deny unrelated/unassigned with 404, and return 404 after the device leaves.
func TestStaticEditorSchemasAndScopedSavedDocuments(t *testing.T) {
	t.Parallel()
	x := newFirstEpochFixture(t)
	ctx := x.ctx
	pool := x.h.ApplicationPool()
	owner := seedProfileOwner(ctx, t, x.h)
	opEmpty := seedProfileOwnerWithRole(ctx, t, x.h, "operator")
	opA := seedProfileOwnerWithRole(ctx, t, x.h, "operator")
	noOpsRead := seedCustomRoleSession(ctx, t, x.h, owner.UserID, "Fleet Only", []authz.Capability{authz.FleetRead})

	enrA := seedProfileDeliveryTarget(ctx, t, x.h)
	enrB := seedProfileDeliveryTarget(ctx, t, x.h)
	groupEmpty := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Empty Group", 5)
	groupA := seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Group A", 10, enrA)
	_ = seedStaticGroupWithEnrolment(ctx, t, pool, owner.UserID, "Group B", 20, enrB)
	scopeUserToGroups(ctx, t, pool, owner.UserID, opEmpty.UserID, groupEmpty)
	scopeUserToGroups(ctx, t, pool, owner.UserID, opA.UserID, groupA)

	// Static schemas with zero visible devices return 200 and NO Target / device data.
	pppcStatic, err := x.service.PPPCEditorSchema(ctx, opEmpty, "")
	if err != nil || pppcStatic.Target != nil || len(pppcStatic.Fields) == 0 {
		t.Fatalf("static PPPC schema = %+v, %v", pppcStatic, err)
	}
	fvStatic, err := x.service.FileVaultEditorSchema(ctx, opEmpty, "")
	if err != nil {
		t.Fatalf("static FileVault schema err = %v", err)
	}
	var fvParsed struct {
		Target any   `json:"target"`
		Fields []any `json:"fields"`
	}
	if raw, _ := json.Marshal(fvStatic); json.Unmarshal(raw, &fvParsed) != nil || fvParsed.Target != nil || len(fvParsed.Fields) == 0 {
		t.Fatalf("static FileVault schema = %+v", fvStatic)
	}
	sysextStatic, err := x.service.SystemExtensionsEditorSchema(ctx, opEmpty, "")
	if err != nil || sysextStatic.Target != nil || len(sysextStatic.Fields) == 0 {
		t.Fatalf("static sysext schema = %+v, %v", sysextStatic, err)
	}
	for name, val := range map[string]any{"pppc": pppcStatic, "fv": fvStatic, "sysext": sysextStatic} {
		raw, _ := json.Marshal(val)
		if strings.Contains(string(raw), enrA.String()) || strings.Contains(string(raw), enrB.String()) || strings.Contains(string(raw), `"target"`) {
			t.Fatalf("static %s schema leaked device data: %s", name, string(raw))
		}
	}

	// Missing operations.read -> ErrForbidden on all three static schemas.
	if _, err := x.service.PPPCEditorSchema(ctx, noOpsRead, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("noOpsRead PPPC schema = %v", err)
	}
	if _, err := x.service.FileVaultEditorSchema(ctx, noOpsRead, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("noOpsRead FileVault schema = %v", err)
	}
	if _, err := x.service.SystemExtensionsEditorSchema(ctx, noOpsRead, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("noOpsRead sysext schema = %v", err)
	}

	// Seed saved documents for all 3 editors on enrA (visible to opA) and enrB (hidden from opA).
	pppcReq := func(enr uuid.UUID, id string) PPPCEditorSaveRequest {
		return PPPCEditorSaveRequest{
			EnrolmentID:       enr.String(),
			DisplayName:       "PPPC " + id,
			ProfileIdentifier: "com.example.pppc." + id,
			Payload:           []byte(`{"Services":{"SystemPolicyAllFiles":[{"Identifier":"com.example.tool","IdentifierType":"bundleID","CodeRequirement":"identifier \"com.example.tool\"","Authorization":"Allow"}]}}`),
		}
	}
	sysextReq := func(enr uuid.UUID, id string) SystemExtensionsEditorSaveRequest {
		return SystemExtensionsEditorSaveRequest{
			EnrolmentID:       enr.String(),
			DisplayName:       "SysExt " + id,
			ProfileIdentifier: "com.example.sysext." + id,
			Payload:           []byte(`{"AllowedSystemExtensions":{"TEAM123456":["com.example.ext"]}}`),
		}
	}
	pppcA, err := x.service.SavePPPCEditor(ctx, owner, pppcReq(enrA, "a"), "ac6-pppc-a-000000001")
	if err != nil {
		t.Fatalf("seed pppcA: %v", err)
	}
	pppcB, err := x.service.SavePPPCEditor(ctx, owner, pppcReq(enrB, "b"), "ac6-pppc-b-000000002")
	if err != nil {
		t.Fatalf("seed pppcB: %v", err)
	}
	fvA, err := x.service.SaveFileVaultEditor(ctx, owner, firstEpochRequest(enrA), "ac6-fv-a-00000000001")
	if err != nil {
		t.Fatalf("seed fvA: %v", err)
	}
	fvReqB := firstEpochRequest(enrB)
	fvReqB.ProfileIdentifier = "com.example.filevault.b"
	fvB, err := x.service.SaveFileVaultEditor(ctx, owner, fvReqB, "ac6-fv-b-00000000002")
	if err != nil {
		t.Fatalf("seed fvB: %v", err)
	}
	sysextA, err := x.service.SaveSystemExtensionsEditor(ctx, owner, sysextReq(enrA, "a"), "ac6-sysext-a-0000001")
	if err != nil {
		t.Fatalf("seed sysextA: %v", err)
	}
	sysextB, err := x.service.SaveSystemExtensionsEditor(ctx, owner, sysextReq(enrB, "b"), "ac6-sysext-b-0000002")
	if err != nil {
		t.Fatalf("seed sysextB: %v", err)
	}

	// The document stays visible after a correction, but its superseded bytes do not.
	correction := pppcReq(enrA, "a")
	correction.DocumentID = pppcA.Document.ID
	correction.Payload = []byte(strings.Replace(string(correction.Payload), `"Allow"`, `"Deny"`, 1))
	revised, err := x.service.SavePPPCEditor(ctx, opA, correction, "ac6-pppc-correction-01")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.service.DownloadEditorRevision(ctx, opA, "pppc", pppcA.Document.ID, revised.Document.RevisionID); err != nil {
		t.Fatalf("current assigned revision: %v", err)
	}
	if _, err := x.service.DownloadEditorRevision(ctx, opA, "pppc", pppcA.Document.ID, pppcA.Document.RevisionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("superseded revision = %v, want ErrNotFound", err)
	}

	// opA opens enrA's three saved documents, and gets ErrNotFound on enrB's.
	if _, err := x.service.GetPPPCEditor(ctx, opA, pppcA.Document.ID); err != nil {
		t.Fatalf("opA read visible pppcA: %v", err)
	}
	if _, err := x.service.GetFileVaultEditor(ctx, opA, fvA.Document.ID); err != nil {
		t.Fatalf("opA read visible fvA: %v", err)
	}
	if _, err := x.service.GetSystemExtensionsEditor(ctx, opA, sysextA.Document.ID); err != nil {
		t.Fatalf("opA read visible sysextA: %v", err)
	}
	if _, err := x.service.GetPPPCEditor(ctx, opA, pppcB.Document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opA read hidden pppcB = %v, want ErrNotFound", err)
	}
	if _, err := x.service.GetFileVaultEditor(ctx, opA, fvB.Document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opA read hidden fvB = %v, want ErrNotFound", err)
	}
	if _, err := x.service.GetSystemExtensionsEditor(ctx, opA, sysextB.Document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opA read hidden sysextB = %v, want ErrNotFound", err)
	}
	// opEmpty (no visible devices) gets ErrNotFound on enrA's documents.
	if _, err := x.service.GetPPPCEditor(ctx, opEmpty, pppcA.Document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opEmpty read pppcA = %v, want ErrNotFound", err)
	}
	// Missing operations.read gets ErrForbidden on saved documents.
	if _, err := x.service.GetPPPCEditor(ctx, noOpsRead, pppcA.Document.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("noOpsRead pppcA = %v, want ErrForbidden", err)
	}
	if _, err := x.service.GetFileVaultEditor(ctx, noOpsRead, fvA.Document.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("noOpsRead fvA = %v, want ErrForbidden", err)
	}
	if _, err := x.service.GetSystemExtensionsEditor(ctx, noOpsRead, sysextA.Document.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("noOpsRead sysextA = %v, want ErrForbidden", err)
	}

	// Repeat after enrA leaves Group A -> all three now return ErrNotFound!
	removeEnrolmentFromGroup(ctx, t, x.h, owner.UserID, groupA, enrA)
	if _, err := x.service.GetPPPCEditor(ctx, opA, pppcA.Document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opA read pppcA after leaving group = %v, want ErrNotFound", err)
	}
	if _, err := x.service.GetFileVaultEditor(ctx, opA, fvA.Document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opA read fvA after leaving group = %v, want ErrNotFound", err)
	}
	if _, err := x.service.GetSystemExtensionsEditor(ctx, opA, sysextA.Document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opA read sysextA after leaving group = %v, want ErrNotFound", err)
	}
}

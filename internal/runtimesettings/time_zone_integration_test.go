package runtimesettings_test

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// The settings read says when an assigned profile makes a device refuse the
// default time zone, and names it only to a reader who may see profiles (#4536).
func TestSettingsReadWarnsWhenAProfileForcesAutomaticTime(t *testing.T) {
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	settingsOnly := seedCustomRoleSession(ctx, t, harness, authz.GovernanceRead)
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	key := runtimesettings.ADEDefaultTimeZone.Key()
	exec := func(sql string, args ...any) {
		t.Helper()
		tx, err := harness.AdminPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// Who assigned the profile is outside this read.
		if _, err = tx.Exec(ctx, "SET LOCAL session_replication_role = replica"); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v: %s", err, sql)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	profile := func(name, value string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		raw := []byte(`<plist version="1.0"><dict><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.applicationaccess</string><key>forceAutomaticDateAndTime</key>` + value + `</dict></array></dict></plist>`)
		digest := sha256.Sum256(raw)
		exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,$2,$3,$4,$5,$6,ARRAY['com.apple.applicationaccess'],'raw_upload')`, id, "com.example."+id.String(), uuid.New(), name, raw, digest[:])
		return id
	}
	assign := func(id uuid.UUID, platform string) {
		t.Helper()
		assignment := uuid.New()
		digest := sha256.Sum256(assignment[:])
		exec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,display_name,current_revision,created_by_user_id,created_at,selector_platform)
 VALUES($1,'profile','all-devices','fixture',1,$2,clock_timestamp(),$3)`, assignment, owner.UserID, platform)
		exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
 VALUES($1,1,'claim',$2,$3,$4,$5,$5,clock_timestamp())`, assignment, id, owner.UserID, owner.ID, digest[:])
	}
	notice := func() string {
		t.Helper()
		view, err := store.OwnerView(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		return view.Notices[key]
	}

	forcing := profile("Clock lockdown", "<true/>")
	assign(profile("Clock left alone", "<false/>"), "ios")
	if got := notice(); got != "" {
		t.Fatalf("notice with no conflicting assignment = %q", got)
	}
	assign(forcing, "macos")
	if got := notice(); got != "" {
		t.Fatalf("a Mac assignment warned about iPhones: %q", got)
	}
	assign(forcing, "ios")
	if got := notice(); !strings.HasPrefix(got, "An assigned profile forces automatic date and time: Clock lockdown.") {
		t.Fatalf("notice = %q", got)
	}
	view, err := store.OwnerView(ctx, settingsOnly)
	if err != nil {
		t.Fatal(err)
	}
	if got := view.Notices[key]; !strings.HasPrefix(got, "An assigned profile forces automatic date and time.") || strings.Contains(got, "lockdown") {
		t.Fatalf("notice without fleet.read = %q", got)
	}

	for value, valid := range map[string]bool{`"Europe/London"`: true, `""`: true, `"Local"`: false, `"Europe/Atlantis"`: false} {
		view, err := store.OwnerView(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		current := settingView(t, view, key)
		if _, err := store.Update(ctx, owner, key, []byte(value), current.Revision); (err == nil) != valid {
			t.Errorf("save %s: err=%v, want accepted=%v", value, err, valid)
		}
	}
}

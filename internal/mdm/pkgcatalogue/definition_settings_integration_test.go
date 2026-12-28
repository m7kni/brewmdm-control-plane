package pkgcatalogue_test

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// settingsReview is the reviewed title with the packages it needs, unapproved.
type settingsReview struct {
	rolloutFixture
	service *thirdpartypatcher.Service
	e       uuid.UUID
	current string // the Mac's live assignment
	input   thirdpartypatcher.AppAutoPatchPreviewInput
}

func newSettingsReview(t *testing.T) *settingsReview {
	t.Helper()
	r := &settingsReview{rolloutFixture: newRolloutFixture(t)}
	r.e = r.mac(t, 8191)
	var err error
	if r.service, err = thirdpartypatcher.NewService(r.h.ApplicationPool(), nil); err != nil {
		t.Fatal(err)
	}
	pin, source := aaprelease.Pinned(), thirdpartypatcher.CurrentDefinitionSource()
	var files []map[string]any
	for _, file := range source.Files {
		files = append(files, map[string]any{"path": file.Path, "size": file.Size, "sha256": file.SHA256, "uid": 0, "gid": 0, "mode": 0o755})
	}
	installer, definitions, title := uuid.New(), uuid.New(), uuid.New()
	r.exec(t, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'Fixture Installer',$5,$6,$7,'CFBundleVersion',$4,now(),'command',NULL),
       ($2,'Fixture Definitions','com.example.definitions.pkg','EXAMPLE001',NULL,NULL,$4,now(),'definitions',NULL),
       ($3,'Fixture Title','com.example.title.pkg','6ZE93BN9HZ','org.audacityteam.audacity','CFBundleShortVersionString',$4,now(),'patcher','audacity3')`,
		installer, definitions, title, r.owner.UserID, pin.InstallerIdentifier, pin.PublisherTeam, pin.BundleIdentifier)
	digest := sha256.Sum256([]byte("definitions"))
	r.exec(t, `INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,definition_files)
 VALUES(gen_random_uuid(),$1,1,decode($4,'hex'),$5,$6,$7,$8,'Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$3,now(),NULL),
       (gen_random_uuid(),$2,1,$9,11,'1.0',NULL,'EXAMPLE001','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$3,now(),$10)`,
		installer, definitions, r.owner.UserID, pin.SHA256, pin.Size, pin.Version+"."+pin.Build, pin.Build, pin.PublisherTeam, digest[:], files)
	r.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES('mdm.appAutoPatch.rolloutOptIn','true',1,$1,$2,now())`, r.owner.UserID, r.owner.ID)
	ignore := true
	r.input = thirdpartypatcher.AppAutoPatchPreviewInput{Release: thirdpartypatcher.AppAutoPatchPreviewRelease, IgnoreExternalDrives: &ignore,
		Titles: []thirdpartypatcher.AppAutoPatchSelection{{ItemID: title.String(), PatcherLabel: "audacity3"}}}
	return r
}

func (r *settingsReview) approve(t *testing.T) {
	t.Helper()
	// The fixture has an approved package of its own, and approval is once only.
	r.exec(t, `UPDATE mdm_package_catalogue_revisions SET approved_at=now(),approved_by_user_id=$1 WHERE approved_at IS NULL`, r.owner.UserID)
}

// assign previews the settings and records them for the Mac, as the console does.
func (r *settingsReview) assign(t *testing.T, settings thirdpartypatcher.AppAutoPatchSettings) error {
	t.Helper()
	r.input.Settings = settings
	preview, err := r.service.PreviewAppAutoPatch(r.ctx, r.owner, r.input)
	if err != nil {
		t.Fatal(err)
	}
	id, err := r.service.ChangeAssignment(r.ctx, r.owner, thirdpartypatcher.AssignmentChange{TargetKind: "enrolment", TargetID: r.e.String(),
		ExpectedID: r.current, Effect: "include", Review: &r.input, ContentSHA256: preview.ContentSHA256})
	if err == nil {
		r.current = id
	}
	return err
}

// shows requires the live assignment to carry these settings and need no review.
func (r *settingsReview) shows(t *testing.T, want thirdpartypatcher.AppAutoPatchSettings) thirdpartypatcher.AssignmentSummary {
	t.Helper()
	snapshot, err := r.service.Assignments(r.ctx, r.owner)
	if err != nil || len(snapshot.Assignments) != 1 {
		t.Fatalf("assignments = %+v, %v; want one", snapshot, err)
	}
	got := snapshot.Assignments[0]
	same := func(a, b *int) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	notices := got.Settings.Notifications == nil && want.Notifications == nil ||
		got.Settings.Notifications != nil && want.Notifications != nil && *got.Settings.Notifications == *want.Notifications
	if got.ID != r.current || got.NeedsReview || !same(got.Settings.DeferralMinutes, want.DeferralMinutes) || !same(got.Settings.DeadlineDays, want.DeadlineDays) || !notices ||
		got.Settings.UpdateWithoutLogin != want.UpdateWithoutLogin {
		t.Fatalf("assignment = %+v with settings %+v, want %+v without a new review", got, got.Settings, want)
	}
	return got
}

// The settings an Owner chooses are read back from the publication, so the
// server can repeat the review. If it could not, the assignment would need a new
// review the moment it was recorded, and nothing would ever be sent.
func TestDefinitionSettingsReachThePublishedPreferences(t *testing.T) {
	t.Parallel()
	r := newSettingsReview(t)
	r.approve(t)
	if err := r.assign(t, thirdpartypatcher.AppAutoPatchSettings{}); err != nil {
		t.Fatal(err)
	}
	plain := r.shows(t, thirdpartypatcher.AppAutoPatchSettings{})
	deferral, deadline, notices := 1440, 3, false
	chosen := thirdpartypatcher.AppAutoPatchSettings{DeferralMinutes: &deferral, DeadlineDays: &deadline, Notifications: &notices, UpdateWithoutLogin: true}
	if err := r.assign(t, chosen); err != nil {
		t.Fatal(err)
	}
	if got := r.shows(t, chosen); got.ContentSHA256 == plain.ContentSHA256 || !got.DeliveryReady {
		t.Fatalf("the edited settings are not a new review that can be sent: %+v", got)
	}
	var ignoring, updating []byte
	if err := r.h.ApplicationPool().QueryRow(r.ctx, `SELECT p.preferences_profile,p.title_preferences_profile FROM third_party_patcher_profile_publications p
 JOIN third_party_patcher_rollout_assignments a ON a.reviewed_content_sha256=p.reviewed_content_sha256 WHERE a.id=$1`, r.current).Scan(&ignoring, &updating); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"ignore-all": ignoring, "title": updating} {
		var profile struct{ PayloadContent []map[string]any }
		if err := plist.Unmarshal(raw, &profile); err != nil || len(profile.PayloadContent) != 4 {
			t.Fatalf("%s preferences have %d payloads, %v", name, len(profile.PayloadContent), err)
		}
		// The approvals reach the Mac and leave it with the preferences.
		for i, want := range []string{"xyz.techitout.appAutoPatch", "com.apple.servicemanagement", "com.apple.TCC.configuration-profile-policy", "com.apple.notificationsettings"} {
			if got := profile.PayloadContent[i]["PayloadType"]; got != want {
				t.Errorf("%s preferences: payload %d = %v, want %s", name, i, got, want)
			}
		}
		for key, want := range map[string]any{
			"DeferralTimerMenu": "60,120,240,1440", "DeadlineDaysHard": uint64(3), "DaysUntilReset": uint64(7), "UpdatesAvailableNotificationsEnabled": false,
			"BackgroundPatchClosedAppsScheduler": "helperDaemon", "BackgroundPatchClosedAppsEnabled": name == "title",
		} {
			if got := profile.PayloadContent[0][key]; got != want {
				t.Errorf("%s preferences: %s = %#v, want %#v", name, key, got, want)
			}
		}
	}
	// Going back shares the first publication and forgets the choices.
	if err := r.assign(t, thirdpartypatcher.AppAutoPatchSettings{}); err != nil {
		t.Fatal(err)
	}
	if got := r.shows(t, thirdpartypatcher.AppAutoPatchSettings{}); got.ContentSHA256 != plain.ContentSHA256 {
		t.Fatalf("the default settings became another review: %+v", got)
	}
	if n := r.count(t, `SELECT count(*) FROM third_party_patcher_profile_publications`); n != 2 {
		t.Fatalf("publications = %d, want one for each choice", n)
	}
}

// Settings that cannot reach the Mac are refused whole, so the assignment before
// them stays. An approved installer is not enough: without the definitions
// package the publication would never be sent.
func TestDefinitionSettingsNeedApprovedPackages(t *testing.T) {
	t.Parallel()
	r := newSettingsReview(t)
	if err := r.assign(t, thirdpartypatcher.AppAutoPatchSettings{}); err != nil {
		t.Fatal(err)
	}
	notices := false
	isRefused := func(approved, why string) {
		t.Helper()
		var refused *thirdpartypatcher.IssuesError
		if err := r.assign(t, thirdpartypatcher.AppAutoPatchSettings{Notifications: &notices}); !errors.As(err, &refused) || len(refused.Issues) != 1 || refused.Issues[0].Code != "packages-not-approved" || !strings.Contains(refused.Issues[0].Message, why) {
			t.Fatalf("settings with %s approved: %v, want packages-not-approved", approved, err)
		}
	}
	isRefused("nothing", "Approve App Auto-Patch 4.1.0 (160) in the package catalogue.")
	r.shows(t, thirdpartypatcher.AppAutoPatchSettings{})
	r.exec(t, `UPDATE mdm_package_catalogue_revisions SET approved_at=now(),approved_by_user_id=$1 WHERE approved_at IS NULL AND definition_files IS NULL`, r.owner.UserID)
	isRefused("only the installer", "approve its definitions package")
	r.approve(t)
	if err := r.assign(t, thirdpartypatcher.AppAutoPatchSettings{Notifications: &notices}); err != nil {
		t.Fatalf("settings with both packages approved: %v", err)
	}
}

// An approved installer that the rollout cannot use is named as such, so an
// Owner does not keep approving what is already approved.
func TestDefinitionSettingsSayWhyTheApprovedInstallerDoesNotMatch(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]struct{ statement, why string }{
		"short version": {`UPDATE mdm_package_catalogue_items SET target_version_field='CFBundleShortVersionString' WHERE installer_identifier=$1`, "compares the short version"},
		"other app":     {`UPDATE mdm_package_catalogue_items SET target_bundle_identifier='com.example.other' WHERE installer_identifier=$1`, "names another app or publisher"},
		"none":          {`UPDATE mdm_package_catalogue_items SET installer_identifier='com.example.other.pkg' WHERE installer_identifier=$1`, "has no App Auto-Patch installer"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newSettingsReview(t)
			r.exec(t, change.statement, aaprelease.Pinned().InstallerIdentifier)
			r.approve(t)
			notices := false
			var refused *thirdpartypatcher.IssuesError
			if err := r.assign(t, thirdpartypatcher.AppAutoPatchSettings{Notifications: &notices}); !errors.As(err, &refused) || !strings.Contains(refused.Issues[0].Message, change.why) {
				t.Fatalf("settings = %v, want a refusal that says %q", err, change.why)
			}
		})
	}
}

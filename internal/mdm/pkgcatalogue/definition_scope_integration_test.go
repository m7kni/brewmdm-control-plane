package pkgcatalogue_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/micromdm/plist"
)

// assignGroup gives a group the assignment that one Mac was seeded with, and
// withdraws that one, so that only the group covers its members.
func (f rolloutFixture) assignGroup(t *testing.T, assignment, group uuid.UUID) {
	t.Helper()
	f.exec(t, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,group_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256)
 SELECT gen_random_uuid(),'group',$2,effect,publication_policy,created_by_user_id,created_by_session_id,clock_timestamp(),
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256
 FROM third_party_patcher_rollout_assignments WHERE id=$1`, assignment, group)
	f.withdraw(t, assignment)
}

func (f rolloutFixture) exclude(t *testing.T, e uuid.UUID) {
	t.Helper()
	f.exec(t, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at)
 VALUES(gen_random_uuid(),'enrolment',$1,'exclude',NULL,$2,$3,clock_timestamp())`, e, f.owner.UserID, f.owner.ID)
}

// editPreferences records and publishes a new review whose only change is the
// preferences, as recording an edited setting in the console does.
func (f rolloutFixture) editPreferences(t *testing.T, assignment uuid.UUID, preferences string) uuid.UUID {
	t.Helper()
	f.withdraw(t, assignment)
	renewed := uuid.New()
	f.exec(t, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256)
 SELECT $2,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,clock_timestamp(),
 reviewed_release,reviewed_installer_sha256,sha256($3::bytea),sha256('edited review'::bytea),NOT ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,sha256($3::bytea)
 FROM third_party_patcher_rollout_assignments WHERE id=$1`, assignment, renewed, []byte(preferences))
	f.exec(t, `INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
 SELECT 3,catalogue_release,settings,saved_by_user_id,saved_by_session_id,clock_timestamp() FROM third_party_patcher_profile_revisions WHERE revision=2`)
	f.exec(t, `INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at,
 reviewed_content_sha256,installer_revision_id,labels_sha256,definition_revision_id,ignore_all_sha256)
 SELECT 3,3,p.catalogue_release,$2::bytea,p.published_by_user_id,p.published_by_session_id,clock_timestamp(),a.reviewed_content_sha256,p.installer_revision_id,p.labels_sha256,p.definition_revision_id,a.ignore_all_sha256
 FROM third_party_patcher_profile_publications p CROSS JOIN third_party_patcher_rollout_assignments a WHERE p.publication=2 AND a.id=$1`, renewed, []byte(preferences))
	return renewed
}

// sentAnything counts the rollout's own commands to a Mac.
func (f rolloutFixture) sentAnything(t *testing.T, e uuid.UUID) int {
	t.Helper()
	return f.commands(t, e, "InstalledApplicationList") + f.commands(t, e, "InstallProfile") + f.commands(t, e, "InstallEnterpriseApplication") + f.commands(t, e, "RemoveProfile")
}

// A group assignment reaches the members that it may reach, and no others. One
// that is excluded later, or leaves the group, gives back what it was sent.
func TestDefinitionRolloutFollowsAGroupAndItsExclusions(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	leaver, dropped, excluded, limited := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 1)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, leaver, ignoreAllProfile(t), false)
	group := f.groupOf(t, leaver, dropped, excluded, limited)
	f.assignGroup(t, assignment, group)
	f.exclude(t, excluded)

	leftAlone := func(when string) {
		t.Helper()
		f.expect(t, limited, "none", "held", pkgcatalogue.IneligibleRights)
		for name, e := range map[string]uuid.UUID{"excluded": excluded, "without the rights": limited} {
			if n := f.sentAnything(t, e); n != 0 {
				t.Fatalf("%s: the Mac %s was sent %d commands", when, name, n)
			}
		}
	}
	f.tick(t)
	f.expect(t, excluded, "none", "held", pkgcatalogue.RolloutConsentNotCurrent)
	f.expect(t, leaver, "none", "held", pkgcatalogue.RolloutInventoryRequired)
	f.expect(t, dropped, "none", "held", pkgcatalogue.RolloutInventoryRequired)
	leftAlone("before any inventory")

	f.answerInventory(t, dropped, apps())
	f.tick(t)
	f.expect(t, dropped, "managed", "eligible", "")
	f.applyIgnoreAll(t, dropped)
	f.exclude(t, dropped)
	f.tick(t)
	f.expect(t, dropped, "stopping", "withdrawal-pending", pkgcatalogue.RolloutRestrictionsRemain)
	f.removeIgnoreAll(t, dropped, "Acknowledged")
	f.tick(t)
	// The group still names it, so the list goes on saying why it gets nothing.
	f.expect(t, dropped, "none", "held", pkgcatalogue.RolloutConsentNotCurrent)

	f.answerInventory(t, leaver, apps())
	f.tick(t)
	f.expect(t, leaver, "managed", "eligible", "")
	f.applyIgnoreAll(t, leaver)
	f.moveGroup(t, group, 2, limited)
	f.tick(t)
	f.expect(t, leaver, "stopping", "withdrawal-pending", pkgcatalogue.RolloutRestrictionsRemain)
	f.removeIgnoreAll(t, leaver, "Acknowledged")
	f.tick(t)
	f.expect(t, leaver, "none", "withdrawn", "")

	leftAlone("at the end")
	for _, e := range []uuid.UUID{leaver, dropped} {
		if n := f.commands(t, e, "InstallProfile"); n != 1 {
			t.Fatalf("a Mac was sent the preferences %d times, want once and not again after it left", n)
		}
	}
}

// An edited setting is a new review. Its preferences replace the ones on the Mac
// in place, and the files follow under the new assignment.
func TestDefinitionRolloutDeliversEditedPreferences(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)

	// The console keeps the profile's identity, so only the bytes differ.
	edited := patcherPreferences(t, ignoreAllUUID, map[string]any{"IgnoreExternalDrives": false})
	renewed := f.editPreferences(t, assignment, edited)
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "")
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "InstallProfile" {
		t.Fatalf("the Mac was not sent the edited preferences: %+v, %v", reply.Command, err)
	}
	var install struct {
		Command struct{ Payload []byte }
	}
	if err := plist.Unmarshal(reply.Body, &install); err != nil || string(install.Command.Payload) != edited {
		t.Fatalf("the Mac was sent other bytes than the edited preferences: %v", err)
	}
	f.answered(t, e, reply.Command.UUID, "Acknowledged")
	f.tick(t)
	if n := f.deliveries(t, e); n != 0 {
		t.Fatalf("%d packages were queued before the Mac showed the edited preferences", n)
	}
	list, kind := f.next(t, e)
	if kind != "ProfileList" {
		t.Fatalf("the Mac was sent %s, want the check of the edited preferences", kind)
	}
	f.answer(t, e, list, map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": ignoreAllIdentifier, "PayloadUUID": ignoreAllUUID}}})
	f.tick(t)
	if n := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1 AND patcher_assignment_id=$2 AND patcher_publication=3`, e, renewed); n != 1 || f.deliveries(t, e) != 1 {
		t.Fatalf("packages under the new review = %d of %d, want the one", n, f.deliveries(t, e))
	}
	if n := f.commands(t, e, "RemoveProfile"); n != 0 {
		t.Fatalf("an edit removed the preferences %d times", n)
	}
}

// A Mac can stay away until the removal it was meant to collect has expired. The
// withdrawal stays pending, and a day later the removal waits for it again.
func TestDefinitionRolloutRepeatsARemovalThatExpired(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.withdraw(t, assignment)
	f.tick(t)
	f.exec(t, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE request_type='RemoveProfile'`)
	if parked, err := f.queue.ParkExpired(f.ctx); err != nil || len(parked) != 1 {
		t.Fatalf("parked = %+v, %v; want the removal", parked, err)
	}
	f.tick(t)
	f.expect(t, e, "stopping", "withdrawal-pending", pkgcatalogue.RolloutRestrictionsRemain)
	if n := f.commands(t, e, "RemoveProfile"); n != 1 {
		t.Fatalf("removals on the day it expired = %d, want 1", n)
	}
	f.exec(t, `UPDATE mdm_profile_intent_receipts SET created_at=created_at-interval '25 hours' WHERE NOT desired_present`)
	f.tick(t)
	if n := f.commands(t, e, "RemoveProfile"); n != 2 {
		t.Fatalf("removals a day later = %d, want a second one", n)
	}
	f.removeIgnoreAll(t, e, "Acknowledged")
	f.tick(t)
	f.expect(t, e, "none", "withdrawn", "")
}

package pkgcatalogue_test

import (
	"testing"

	"github.com/google/uuid"
)

// reviewUnapproved replaces an assignment with one for a newer review whose
// packages nobody has approved yet, as recording it in the console does.
func (f rolloutFixture) reviewUnapproved(t *testing.T, assignment uuid.UUID) uuid.UUID {
	t.Helper()
	f.withdraw(t, assignment)
	renewed := uuid.New()
	f.exec(t, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256)
 SELECT $2,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,clock_timestamp(),
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,sha256('next review'::bytea),ignore_external_drives,reviewed_titles,sha256('next files'::bytea)
 FROM third_party_patcher_rollout_assignments WHERE id=$1`, assignment, renewed)
	return renewed
}

// Recording a new review before its packages are approved is not a withdrawal:
// the Mac keeps the preferences. Withdrawing the new assignment still is one.
func TestDefinitionRolloutHoldsAReviewWithoutAnApprovedPackage(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)

	renewed := f.reviewUnapproved(t, assignment)
	f.tick(t)
	if n := f.commands(t, e, "RemoveProfile"); n != 0 {
		t.Fatalf("%d profile removals were queued for a Mac whose new review has no approved package", n)
	}
	f.expect(t, e, "managed", "held", "package-not-approved")
	if n := f.deliveries(t, e); n != 0 {
		t.Fatalf("%d packages were queued without an approved one", n)
	}

	f.withdraw(t, renewed)
	f.tick(t)
	f.expect(t, e, "stopping", "withdrawal-pending", "restrictions-remain")
	if n := f.commands(t, e, "RemoveProfile"); n != 1 {
		t.Fatalf("profile removals after the withdrawal = %d, want 1", n)
	}
}

// Turning rollout off ends the hold as it ends every assignment.
func TestDefinitionRolloutOffEndsTheHoldWithoutAnApprovedPackage(t *testing.T) {
	t.Parallel()
	m := &claimMac{rolloutFixture: newRolloutFixture(t)}
	m.e = m.mac(t, 8191)
	assignment, _, _ := seedDefinitionConsent(t, m.deliveryFixture, m.e, ignoreAllProfile(t), false)
	m.tick(t)
	m.answerInventory(t, m.e, apps())
	m.tick(t)
	m.applyIgnoreAll(t, m.e)
	m.reviewUnapproved(t, assignment)
	m.tick(t)
	m.expect(t, m.e, "managed", "held", "package-not-approved")
	m.optIn(t, false)
	m.expect(t, m.e, "stopping", "withdrawal-pending", "restrictions-remain")
}

// The replaced assignment no longer covers its title, so the Mac goes back to
// ignoring every title and is held there, with the patcher it has.
func TestTitleActivationStopsAndHoldsWithoutAnApprovedPackage(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.reviewUnapproved(t, m.assignment)
	m.tick(t)
	m.claims(t, "stopping")
	m.expect(t, m.e, "managed", "held", "title-stopping")
	m.poll(t)
	m.holds(t, ignoreAllUUID, "after the new review")
	m.tick(t)
	m.claims(t, "released restrictions-restored")
	m.expect(t, m.e, "managed", "held", "package-not-approved")
	m.poll(t)
	m.holds(t, ignoreAllUUID, "while no package is approved")
	if n := m.commands(t, m.e, "RemoveProfile"); n != 0 {
		t.Fatalf("profile removals = %d, want none while the Mac is held", n)
	}
}

package pkgcatalogue_test

import (
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

// newReviewedRollout checks an assignment against the review that this server
// would show now, as the console does.
func newReviewedRollout(t *testing.T) rolloutFixture {
	t.Helper()
	f := newRolloutFixture(t)
	service, err := thirdpartypatcher.NewService(f.h.ApplicationPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.review.shipped = service.NeedsReviewTx
	return f
}

// The console and the rollout must agree: an assignment whose recorded review is
// not the current one starts nothing on a Mac.
func TestDefinitionRolloutHoldsAnAssignmentThatNeedsReview(t *testing.T) {
	t.Parallel()
	f := newReviewedRollout(t)
	e := f.mac(t, 8191)
	seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	if got := f.shown(t, e); got.State != "review-required" {
		t.Fatalf("the console shows %q, want review-required", got.State)
	}
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	if n := f.commands(t, e, "InstallProfile"); n != 0 {
		t.Fatalf("%d preferences profiles were queued for an assignment that needs review", n)
	}
	f.expect(t, e, "none", "held", "review-required")
}

// A server can be upgraded while work for a Mac waits in its queue. The Mac can
// ask for it before the rollout visits, and must not get it.
func TestDefinitionRolloutKeepsQueuedWorkWhileAReviewIsNeeded(t *testing.T) {
	t.Parallel()
	m := &claimMac{rolloutFixture: newRolloutFixture(t)}
	m.e = m.mac(t, 8191)
	token, _ := m.silentMac(t, m.e)
	seedDefinitionConsent(t, m.deliveryFixture, m.e, ignoreAllProfile(t), false)
	m.tick(t)
	m.answerInventory(t, m.e, apps())
	m.tick(t)

	// upgraded has the Mac poll before and after the rollout's next visit, and
	// then reviews the assignment.
	upgraded := func(waiting string) {
		t.Helper()
		m.review.needed, m.installs, m.profiles = true, 0, 0
		m.poll(t)
		m.tick(t)
		m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutReviewRequired)
		m.poll(t)
		if m.installs+m.profiles != 0 {
			t.Fatalf("the Mac was sent %s while a review was needed", waiting)
		}
		m.review.needed = false
		m.elapse(t)
		m.tick(t)
	}
	upgraded("the ignore-all preferences")
	m.poll(t)
	if !m.preferences {
		t.Fatal("the ignore-all preferences did not follow the review")
	}
	m.tick(t)
	upgraded("the definition files")
	m.poll(t)
	if m.installs != 1 {
		t.Fatalf("definition packages sent after the review = %d, want 1", m.installs)
	}
	m.report(t, token, definitionFixtureReading())
	m.tick(t)
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutInstallerPending)
	upgraded("the installer")
	m.report(t, token, definitionFixtureReading())
	m.tick(t)

	// The review also decides whether a package can be fetched.
	m.step(t, "send")
	handler := m.packageRoutes(t)
	m.review.needed = true
	if response := hostedHTTP(m.ctx, handler, m.manifest, ""); response.Code != http.StatusNotFound {
		t.Fatalf("installer manifest HTTP %d while a review is needed, want 404", response.Code)
	}
	m.review.needed = false
	m.downloadsInstaller(t, handler, m.manifest)
}

// What is on the Mac already stays, a started title included, and the Mac goes
// on reporting. Only a change on the Mac itself still stops the title.
func TestTitleActivationIsLeftAloneWhileAReviewIsNeeded(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	profiles := m.commands(t, m.e, "InstallProfile")
	m.review.needed = true
	m.tick(t)
	m.poll(t)
	m.tick(t)
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutReviewRequired)
	m.claims(t, "active")
	m.holds(t, titleProfileUUID, "while a review is needed")
	if n := m.commands(t, m.e, "InstallProfile") + m.commands(t, m.e, "RemoveProfile"); n != profiles {
		t.Fatalf("profile commands went from %d to %d while a review was needed", profiles, n)
	}
	if scopes := m.reportable(t); len(scopes) != 1 {
		t.Fatalf("the agent is asked about %d titles, want the active one", len(scopes))
	}

	m.report(t, m.token, definitionFixtureReading()[:2])
	m.tick(t)
	m.claims(t, "stopping")
	m.poll(t)
	m.holds(t, ignoreAllUUID, "with other definition files")
	m.tick(t)
	m.claims(t, "released restrictions-restored")
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutReviewRequired)
}

// A title that has not started waits for the review, and then starts.
func TestTitleActivationStartsOnlyAfterTheReview(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.review.needed = true
	m.tick(t)
	m.claims(t)
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutReviewRequired)
	m.review.needed = false
	m.activate(t)
}

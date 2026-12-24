package pkgcatalogue_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// #1573: the first answer after a package install can list the app twice, once
// as a placeholder still installing. The request keeps waiting and the next
// answer confirms it, although the placeholder is still listed.
func TestSelfServiceConfirmsAnAppListedBesideItsPlaceholder(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "placeholder")
	install, _ := f.next(t, e)
	f.answer(t, e, install, nil)
	app := tool("1.2.3")
	app["BundleSize"] = 3047456
	installing := map[string]any{"Identifier": "com.example.tool", "Name": "com.example.tool", "ShortVersion": "1.2.3", "Version": "1.2.3", "Installing": true}
	verify, _ := f.next(t, e)
	f.answer(t, e, verify, apps(installing, app))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestAwaitingConfirmation {
		t.Fatalf("while the Mac says installing = %s (%s), want awaiting-confirmation", got.State, reasonOf(got))
	}
	left := map[string]any{"Identifier": "com.example.tool", "ShortVersion": "1.2.3", "Version": "1.2.3", "Installing": false, "BundleSize": 1}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerInventory(t, e, apps(left, app))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestConfirmed {
		t.Fatalf("once installed = %s (%s), want confirmed", got.State, reasonOf(got))
	}
}

// The delivery check accepts either version field and the request only the
// item's. A request that failed on such an answer is confirmed by a later one
// inside the same verification window.
func TestSelfServiceNotVerifiedRequestIsConfirmedByALaterAnswer(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "later-answer")
	install, _ := f.next(t, e)
	f.answer(t, e, install, nil)
	other := tool("1.2.2")
	other["Version"] = "1.2.3"
	verify, _ := f.next(t, e)
	f.answer(t, e, verify, apps(other))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestFailed || reasonOf(got) != pkgcatalogue.FailureNotVerified {
		t.Fatalf("with the version in the other field = %s (%s), want failed (not-verified)", got.State, reasonOf(got))
	}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerInventory(t, e, apps(tool("1.2.3")))
	if got := f.requestState(t, request.ID); got.State != pkgcatalogue.RequestConfirmed {
		t.Fatalf("after the expected version = %s (%s), want confirmed", got.State, reasonOf(got))
	}
}

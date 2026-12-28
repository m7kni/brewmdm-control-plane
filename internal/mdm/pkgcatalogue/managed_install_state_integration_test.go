package pkgcatalogue_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

func readManagedInstallState(t *testing.T, router http.Handler, device uuid.UUID) catalogueprotocol.ManagedCatalogueItemV4 {
	t.Helper()
	response := sendManagedCatalogue(t, router, managedQueryRoute, selfServiceFixtureSecret(device), map[string]any{
		"schemaVersion": 4, "localUser": managedLocalUser(staff.UID, staff.AuditSessionID),
	}, "")
	var page catalogueprotocol.ManagedCatalogueQueryResponseV4
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || page.SchemaVersion != 4 || len(page.Items) != 1 {
		t.Fatalf("version 4 catalogue = %d %s; want one item", response.Code, response.Body)
	}
	return page.Items[0]
}

// #406: the page says what the Mac has installed and offers a request only where
// one would do something. Submission agrees: it refuses whatever a fresh answer
// makes unavailable, except the same version, which it still accepts.
func TestManagedCatalogueServesWhatTheMacHasInstalled(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	cases := []struct {
		name           string
		arrange        func(uuid.UUID)
		state, version string
		available      bool
		refused        bool
	}{
		{"never answered", func(uuid.UUID) {}, "unknown", "", true, false},
		{"stale", func(e uuid.UUID) { f.reported(t, e, apps(tool("1.2.3"))); f.ageAnswers(t, e) }, "unknown", "", true, false},
		{"absent", func(e uuid.UUID) { f.reported(t, e, apps()) }, "not-installed", "", true, false},
		{"older", func(e uuid.UUID) { f.reported(t, e, apps(tool("1.2.2"))) }, "update-available", "1.2.2", true, false},
		{"same", func(e uuid.UUID) { f.reported(t, e, apps(tool("1.2.3"))) }, "up-to-date", "1.2.3", false, false},
		{"newer", func(e uuid.UUID) { f.reported(t, e, apps(tool("1.2.4"))) }, "up-to-date", "1.2.4", false, true},
		{"incomparable", func(e uuid.UUID) { f.reported(t, e, apps(tool("2.0-beta"))) }, "installed", "2.0-beta", false, true},
		{"two different copies", func(e uuid.UUID) { f.reported(t, e, apps(tool("1.2.2"), tool("1.2.4"))) }, "unknown", "", false, true},
	}
	macs, tokens, devices := make([]uuid.UUID, len(cases)), make([]endpoint.SessionTokenDigest, len(cases)), make([]uuid.UUID, len(cases))
	for index := range cases {
		macs[index] = f.mac(t, 8191)
		tokens[index], devices[index] = f.silentMac(t, macs[index])
	}
	offer := f.offer(t, f.groupOf(t, macs...), pkgcatalogue.ApprovalRequired)
	router := f.managedCatalogueRouter(t)
	for index, c := range cases {
		c.arrange(macs[index])
		item := readManagedInstallState(t, router, devices[index])
		version := ""
		if item.InstalledVersion != nil {
			version = *item.InstalledVersion
		}
		if string(item.InstallState) != c.state || version != c.version || item.RequestAvailable != c.available {
			t.Errorf("%s = %s %q available %t; want %s %q %t", c.name, item.InstallState, version, item.RequestAvailable, c.state, c.version, c.available)
		}
		// The first versions keep what they said before.
		if v1, body := readStaffManagedSelection(t, router, devices[index], offer); !v1.RequestAvailable {
			t.Errorf("%s changed the version 1 page: %s", c.name, body)
		}
		_, _, err := f.service.SubmitSelfServiceRequest(f.ctx, tokens[index], submission(c.name, "install", offer))
		if (c.refused && !errors.Is(err, pkgcatalogue.ErrConflict)) || (!c.refused && err != nil) {
			t.Errorf("%s: submission = %v, want refused %t", c.name, err, c.refused)
		}
	}
}

// A short version that two builds share may be the older one, so an update is
// offered. The page never shows the marker for a build that was not reported.
func TestManagedCatalogueOffersAnUpdateOverABuildThatMayBeOlder(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	left := 100
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	f.first = f.sharedShort(t)
	e := f.mac(t, 8191)
	_, device := f.silentMac(t, e)
	f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	f.reported(t, e, apps(listedShort("2.1")))
	if item := readManagedInstallState(t, f.managedCatalogueRouter(t), device); string(item.InstallState) != "update-available" || item.InstalledVersion != nil || !item.RequestAvailable {
		t.Errorf("item = %+v; want an update to request, with no version", item)
	}
}

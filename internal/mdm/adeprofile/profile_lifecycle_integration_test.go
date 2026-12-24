package adeprofile_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
)

func TestConsoleADEProfileRetirement(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "FIXTURE-MAC")
	c.define()
	p := c.list().Profiles[0]
	path := "/api/v1/mdm/ade-profiles/" + p.ID + "/retirement"
	if w := c.request(0, http.MethodPost, path, `{}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("retirement without a session: HTTP %d", w.Code)
	}
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(uuid.New(), "FIXTURE-MAC")), http.StatusAccepted)
	if w := c.request(ownerSession, http.MethodPost, path, `{}`); w.Code != http.StatusConflict {
		t.Fatalf("retirement during assignment: HTTP %d", w.Code)
	}
	c.run(true)
	if w := c.request(ownerSession, http.MethodPost, path, `{}`); w.Code != http.StatusConflict {
		t.Fatalf("retirement of assigned profile: HTTP %d", w.Code)
	}
	// Simulate a later sync reporting that the device no longer uses the profile.
	c.apple.devices["FIXTURE-MAC"] = ""
	lifecycle, clearCredential, err := c.connect(t.Context(), fixtureServer, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clearCredential()
	if _, err = lifecycle.SyncWithSummary(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := c.apple.calls
	for range 2 {
		if w := c.request(ownerSession, http.MethodPost, path, `{}`); w.Code != http.StatusNoContent {
			t.Fatalf("retirement of unused profile: HTTP %d", w.Code)
		}
	}
	if len(c.list().Profiles) != 0 || c.apple.calls != before {
		t.Fatal("retirement did not hide the profile locally without calling Apple")
	}
	if w := c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(uuid.New(), "FIXTURE-MAC")); w.Code != http.StatusNotFound {
		t.Fatalf("assignment to retired profile: HTTP %d", w.Code)
	}
}

func TestConsoleADEProfileDefaultRetirement(t *testing.T) {
	t.Parallel()
	// There are no devices yet, so the first retirement is blocked by the
	// configured default alone. The arrival below exercises queued work.
	c := newConsole(t)
	c.define()
	p := c.list().Profiles[0]
	retire := "/api/v1/mdm/ade-profiles/" + p.ID + "/retirement"
	const defaults = "/api/v1/mdm/ade-profile-defaults/macos"
	selection := `{"profileId":"` + p.ID + `"}`
	set := decode[adeprofile.DefaultSelection](c, c.request(ownerSession, http.MethodPost, defaults, selection), http.StatusOK)
	if set.ProfileID == nil || *set.ProfileID != p.ID || !c.list().Profiles[0].IsDefault {
		t.Fatal("the configured default was not returned and marked")
	}
	if w := c.request(ownerSession, http.MethodPost, retire, `{}`); w.Code != http.StatusConflict {
		t.Fatalf("retirement of an unused but configured default = %d, want 409", w.Code)
	}
	if !c.list().Profiles[0].IsDefault {
		t.Fatal("refused retirement cleared the default")
	}
	lifecycle, release, err := c.connect(t.Context(), fixtureServer, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	sync := func() {
		t.Helper()
		if _, err := lifecycle.SyncWithSummary(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	c.apple.devices["FIXTURE-ARRIVAL"] = ""
	sync()

	cleared := decode[adeprofile.DefaultSelection](c, c.request(ownerSession, http.MethodPost, defaults, `{"profileId":null}`), http.StatusOK)
	if cleared.ProfileID != nil || c.list().Profiles[0].IsDefault {
		t.Fatal("clearing the default did not leave the profile available")
	}
	if w := c.request(ownerSession, http.MethodPost, retire, `{}`); w.Code != http.StatusConflict {
		t.Fatalf("retirement with a queued default assignment = %d, want 409", w.Code)
	}
	c.run(true)
	latest := c.list().Changes[0]
	if !latest.Automatic || latest.Outcome != adeprofile.OutcomeCompleted || c.apple.devices["FIXTURE-ARRIVAL"] != p.ProfileUUID {
		t.Fatal("clearing the default changed an admitted arrival or lost its automatic attribution")
	}
	c.apple.devices["FIXTURE-ARRIVAL"] = ""
	c.apple.devices["FIXTURE-AFTER-CLEAR"] = ""
	sync()
	c.run(false)
	before := c.apple.calls
	if w := c.request(ownerSession, http.MethodPost, retire, `{}`); w.Code != http.StatusNoContent {
		t.Fatalf("retirement after clearing the default = %d, want 204", w.Code)
	}
	if w := c.request(ownerSession, http.MethodPost, defaults, selection); w.Code != http.StatusNotFound {
		t.Fatalf("selecting a retired default = %d, want 404", w.Code)
	}
	if w := c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(uuid.New(), "FIXTURE-MAC")); w.Code != http.StatusNotFound {
		t.Fatalf("requesting a new assignment to a retired profile = %d, want 404", w.Code)
	}
	if len(c.list().Profiles) != 0 || c.apple.calls != before {
		t.Fatal("retirement should hide the unused profile without calling Apple")
	}
	c.apple.devices["FIXTURE-AFTER-CLEAR"] = p.ProfileUUID
	sync()
	listed := decode[struct {
		Profiles []struct {
			adeprofile.Profile
			Retired bool `json:"retired"`
		} `json:"profiles"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profiles", ""), http.StatusOK)
	if profiles := listed.Profiles; len(profiles) != 1 || !profiles[0].Retired || profiles[0].IsDefault || profiles[0].ObservedDevices != 1 {
		t.Fatalf("readback of a device using a retired profile lost its context: %+v", profiles)
	}
}

func TestConsoleADEProfileReleaseCatalogue(t *testing.T) {
	t.Parallel()
	c := newConsole(t)
	w := c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profile-options/macos", "")
	catalogue := decode[struct {
		Releases []struct {
			OSMajor int `json:"osMajor"`
			OSMinor int `json:"osMinor"`
		} `json:"releases"`
	}](c, w, http.StatusOK)
	if len(catalogue.Releases) == 0 || catalogue.Releases[0].OSMajor != 27 || catalogue.Releases[0].OSMinor != 2 {
		t.Fatalf("release catalogue does not start at the pinned public release: %+v", catalogue)
	}
}

func TestConsoleADEProfileAutoAdvance(t *testing.T) {
	t.Parallel()
	c := newConsole(t)
	for _, change := range []map[string]any{
		{"platform": "ios"}, {"platform": "ipados"}, {"osMajor": 10}, {"isSupervised": false, "isMdmRemovable": true},
		{"language": "en-GB"}, {"region": "gb"}, {"region": "ZZ"}, {"region": nil},
	} {
		input := map[string]any{"autoAdvanceSetup": true, "language": "en", "region": "GB", "skipSetupItems": []string{}}
		for key, value := range change {
			input[key] = value
		}
		w := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), input))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("ineligible auto-advance (%v): HTTP %d", change, w.Code)
		}
	}
	input := map[string]any{"autoAdvanceSetup": true, "language": "jpn", "region": "JP", "skipSetupItems": []string{}, "osMajor": 11}
	id := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(id, input)), http.StatusAccepted)
	c.run(true)
	if detail := c.change(id); detail.Outcome != "completed" || len(detail.Devices) != 0 {
		t.Fatalf("definition should complete without assignment: %+v", detail)
	}
	wire := c.apple.defined[0]
	if wire["auto_advance_setup"] != true || wire["language"] != "jpn" || wire["region"] != "JP" || c.apple.assignments != 0 {
		t.Fatalf("wrong Apple definition or an implicit assignment: %+v", wire)
	}
}

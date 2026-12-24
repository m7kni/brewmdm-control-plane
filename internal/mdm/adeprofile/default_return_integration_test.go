package adeprofile_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

func TestConsoleADEDefaultReassignsAfterProviderReturn(t *testing.T) {
	t.Parallel()
	const serial, explicit = "RETURNING-MAC", "EXPLICIT-MAC"
	c := newConsole(t, serial, explicit)
	c.define()
	change := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(change, explicit)), http.StatusAccepted)
	c.run(true)
	if got := results(c.change(change))[explicit]; got != "assigned" {
		t.Fatalf("fixture did not assign the explicit profile: %q", got)
	}
	setDefault := func(profile string) {
		t.Helper()
		decode[adeprofile.DefaultSelection](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/macos",
			`{"profileId":"`+aderead.RecordID(profile)+`"}`), http.StatusOK)
	}
	setDefault("PROFILE-ONE")
	c.run(true)
	initial := c.list().Changes[0]
	if c.apple.assignments != 2 || !initial.Automatic || initial.Outcome != adeprofile.OutcomeCompleted || initial.Readback == nil || initial.Readback.Current != 1 {
		t.Fatalf("fixture did not confirm the first automatic assignment: calls=%d change=%+v", c.apple.assignments, initial)
	}

	// Neither a missing device in a full snapshot nor an ordinary empty
	// modification is evidence of a new membership.
	delete(c.apple.devices, serial)
	c.fullSync()
	c.run(false)
	c.apple.devices[serial] = ""
	syncConsole(t, c)
	c.run(false)

	// Both devices now return with an explicit Apple add after a delete.
	// Only the original automatic assignment can be replaced.
	c.apple.devices[explicit] = ""
	removedAt := time.Now().UTC().Add(time.Duration(c.apple.operations+1) * time.Millisecond)
	c.apple.emptyOperations = map[string]providerOperation{
		serial:   {"deleted", removedAt},
		explicit: {"deleted", removedAt},
	}
	syncConsole(t, c)
	c.run(false)
	returned := providerOperation{"added", removedAt.Add(time.Millisecond)}
	c.apple.emptyOperations[serial] = returned
	c.apple.emptyOperations[explicit] = returned
	syncConsole(t, c)
	syncConsole(t, c) // Same operation, not a second membership.
	readDevice := func() *aderead.Device {
		t.Helper()
		return decode[aderead.Detail](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-devices/"+aderead.RecordID(serial), ""), http.StatusOK).Device
	}
	if device := readDevice(); device == nil || device.ProfileStatus == nil || *device.ProfileStatus != "empty" || device.ProfileUUID != nil {
		t.Fatalf("fixture did not project a current empty device: %+v", device)
	}
	beforeSave := c.list().DefaultEligibleDevices["macos"]
	c.seed(`INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition,defined_credential_version)
 SELECT server_id,'PROFILE-TWO',platform,os_major,os_minor,definition,defined_credential_version
 FROM mdm_ade_profiles WHERE server_id=$1 AND profile_uuid='PROFILE-ONE'`, fixtureServer)
	setDefault("PROFILE-TWO")
	c.apple.throttleOnce = serial
	if worked, err := c.runner.RunOnce(t.Context()); err != nil || !worked {
		t.Fatalf("confirmed Apple return did not queue the known empty device: worked=%t, err=%v", worked, err)
	}
	if beforeSave != 1 || c.apple.assignments != 4 || c.apple.devices[serial] != "PROFILE-TWO" || c.apple.devices[explicit] != "" {
		t.Fatalf("return preview/assignment got count=%d, calls=%d, devices=%v; want only the returned Mac on the new default after one throttle", beforeSave, c.apple.assignments, c.apple.devices)
	}
	latest := c.list().Changes[0]
	if latest.ID == initial.ID || !latest.Automatic || latest.Readback == nil || latest.Readback.Current != 1 || results(c.change(uuid.MustParse(latest.ID)))[serial] != "assigned" {
		t.Fatalf("return did not take the automatic intent/readback path: %+v", latest)
	}
	if device := readDevice(); device == nil || !device.AssignedByDefault {
		t.Fatal("returned device lacks automatic assignment attribution")
	}
	c.run(false)

	// Even with no new provider success, a failed return is not an invitation
	// to send on every worker tick or replay of the same add.
	removedAt = time.Now().UTC().Add(time.Duration(c.apple.operations+1) * time.Millisecond)
	c.apple.devices[serial] = ""
	c.apple.emptyOperations[serial] = providerOperation{"deleted", removedAt}
	syncConsole(t, c)
	c.apple.emptyOperations[serial] = providerOperation{"added", removedAt.Add(time.Millisecond)}
	c.apple.answers[serial] = "FAILED"
	syncConsole(t, c)
	c.run(true)
	syncConsole(t, c)
	c.run(false)
	if c.apple.assignments != 5 || c.apple.devices[serial] != "" {
		t.Fatalf("failed return was replayed: calls=%d device=%q", c.apple.assignments, c.apple.devices[serial])
	}
}

func TestConsoleADEDefaultReassignsAfterFullOnlyReadback(t *testing.T) {
	t.Parallel()
	const serial, unconfirmed, noDeparture = "RETURNING-MAC", "UNCONFIRMED-MAC", "NO-DEPARTURE-MAC"
	c := newConsole(t, serial, unconfirmed, noDeparture)
	c.define()
	decode[adeprofile.DefaultSelection](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/macos",
		`{"profileId":"`+aderead.RecordID("PROFILE-ONE")+`"}`), http.StatusOK)

	// Apple accepts all three assignments, but the incremental feed omits
	// them. The full fallback reports two without operation metadata.
	c.apple.omitIncremental = true
	c.apple.omitFullOperation = true
	c.apple.omitAssignedSerial = unconfirmed
	c.run(true)
	initial := c.list().Changes[0]
	initialResults := results(c.change(uuid.MustParse(initial.ID)))
	if !initial.Automatic || initial.Outcome != adeprofile.OutcomeCompleted || initial.Readback == nil || initial.Readback.Current != 2 || initial.Readback.NotCurrent != 1 ||
		initialResults[serial] != "assigned" || initialResults[unconfirmed] != "assigned" || initialResults[noDeparture] != "assigned" || c.apple.assignments != 1 {
		t.Fatalf("fixture did not record three automatic successes with two current readbacks: change=%+v results=%v calls=%d", initial, initialResults, c.apple.assignments)
	}
	var assignedOps int
	if err := c.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_device_operations
 WHERE server_id=$1 AND document->>'profile_status' IN ('assigned','pushed')`, fixtureServer).Scan(&assignedOps); err != nil || assignedOps != 0 {
		t.Fatalf("fixture retained assigned operation rows: %d, %v", assignedOps, err)
	}

	// The third device is absent during a full fetch, not explicitly deleted.
	delete(c.apple.devices, noDeparture)
	c.fullSync()
	c.apple.omitIncremental = false
	removedAt := time.Now().UTC().Add(time.Duration(c.apple.operations+1) * time.Millisecond)
	c.apple.devices[serial], c.apple.devices[unconfirmed] = "", ""
	c.apple.emptyOperations = map[string]providerOperation{
		serial:      {"deleted", removedAt},
		unconfirmed: {"deleted", removedAt},
	}
	syncConsole(t, c)
	c.apple.devices[noDeparture] = ""
	returned := providerOperation{"added", removedAt.Add(time.Millisecond)}
	for _, device := range []string{serial, unconfirmed, noDeparture} {
		c.apple.emptyOperations[device] = returned
	}
	syncConsole(t, c)
	for _, device := range []string{serial, unconfirmed, noDeparture} {
		detail := decode[aderead.Detail](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-devices/"+aderead.RecordID(device), ""), http.StatusOK)
		if d := detail.Device; d == nil || d.ProfileStatus == nil || *d.ProfileStatus != "empty" || d.ProfileUUID != nil {
			t.Fatalf("fixture did not project %s as currently empty: %+v", device, detail.Device)
		}
	}
	if eligible := c.list().DefaultEligibleDevices["macos"]; eligible != 1 {
		t.Fatalf("full-only return preview = %d, want 1 confirmed return", eligible)
	}
	c.run(true)
	latest := c.list().Changes[0]
	latestResults := results(c.change(uuid.MustParse(latest.ID)))
	if latest.ID == initial.ID || !latest.Automatic || latest.Readback == nil || latest.Readback.Current != 1 ||
		latestResults[serial] != "assigned" || c.apple.assignments != 2 || c.apple.devices[serial] != "PROFILE-ONE" ||
		c.apple.devices[unconfirmed] != "" || c.apple.devices[noDeparture] != "" {
		t.Fatalf("only the confirmed return should be assigned: change=%+v results=%v devices=%v calls=%d", latest, latestResults, c.apple.devices, c.apple.assignments)
	}
	c.run(false)
}

func (c *console) fullSync() {
	c.t.Helper()
	service, release, err := c.connect(c.t.Context(), fixtureServer, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	defer release()
	if _, err = service.(*adesync.Service).FullSyncWithSummary(c.t.Context()); err != nil {
		c.t.Fatal(err)
	}
}

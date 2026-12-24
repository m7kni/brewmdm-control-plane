package appsbooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

type licenceCall struct {
	serial string
	op     Operation
}

const licenceFixtureBundle = "app.example.store-fixture"

// licenceProvider answers Apple's Apps and Books API for one asset with the
// given supported platforms, records each licence request and completes every
// polled event it accepted, or that pending already names.
func licenceProvider(t *testing.T, f custodyFixture, asset Asset, platforms []string, calls *[]licenceCall, pending map[string]licenceCall) http.RoundTripper {
	t.Helper()
	config := bytes.Replace(fixture(t, "service-config.json"), []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","contentMetadataLookup":"`+metadataConfigURL+`","clientConfig":`), 1)
	respond := func(payload []byte) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(payload))}, nil
	}
	return roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/mdm/v2/service/config" {
			return respond(config)
		}
		body := map[string]any{"uId": f.unit.UID, "mdmInfo": f.unit.MdmInfo}
		switch r.URL.Path {
		case "/mdm/v2/client/config":
			body["tokenExpirationDate"] = f.providerExpiry.Format(time.RFC3339)
		case "/mdm/v2/assets":
			body["currentPageIndex"], body["totalPages"], body["size"], body["versionId"] = 0, 1, 1, "fixture-asset-page"
			body["unlimitedAssets"] = []any{map[string]any{"adamId": asset.AdamID, "pricingParam": asset.PricingParam, "productType": "App", "deviceAssignable": true, "revocable": true, "supportedPlatforms": platforms}}
		case "/WebObjects/MZStorePlatform.woa/wa/lookup":
			if r.Method != http.MethodGet || r.URL.Query().Get("id") != asset.AdamID || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("expected a tokenless metadata lookup for the fixture asset")
			}
			body = map[string]any{"results": map[string]any{asset.AdamID: map[string]any{"id": json.Number(asset.AdamID), "bundleId": licenceFixtureBundle}}}
		case "/mdm/v2/assets/associate", "/mdm/v2/assets/disassociate":
			var request ManageRequest
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Assets) != 1 || request.Assets[0] != asset || len(request.SerialNumbers) != 1 {
				t.Fatal("Apple request did not carry the exact asset and one device")
			}
			op := Associate
			if r.URL.Path == "/mdm/v2/assets/disassociate" {
				op = Disassociate
			}
			call := licenceCall{request.SerialNumbers[0], op}
			*calls = append(*calls, call)
			event := fmt.Sprintf("fixture-provider-event-%d", len(*calls))
			pending[event] = call
			body["eventId"] = event
		case "/mdm/v2/status":
			event := r.URL.Query().Get("eventId")
			call, ok := pending[event]
			if !ok {
				t.Fatalf("polled an event not accepted by the provider: %q", event)
			}
			body["eventType"], body["eventStatus"], body["numRequested"], body["numCompleted"] = call.op, "COMPLETE", 1, 1
		default:
			t.Fatalf("unexpected provider path: %q", r.URL.Path)
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return respond(raw)
	})
}

func (f catalogueStoreFixture) seedInstallMac(t *testing.T, serial string) uuid.UUID {
	t.Helper()
	mac, channel := uuid.New(), "apps-mac-"+uuid.NewString()
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'macos','Mac','macOS','15.7',$2,$3)`, []any{channel, uuid.New(), serial}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, []any{mac, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{mac}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, query.sql, query.args...); err != nil {
			t.Fatal(err)
		}
	}
	return mac
}

// One Mac is already in the group, another joins later, and a third is
// assigned directly. The serving worker must discover and install all three.
func TestLicencePlanAllocatesAndInstallsOnAnAssignedMac(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	const serial = "fixture-mac-serial"
	stores := catalogueStoreFixture{ledgerFixture: f.ledgerFixture, session: f.session}
	group := stores.seedGroup(t, "Mac licence group")
	mac := stores.seedInstallMac(t, serial)
	join := func(device uuid.UUID) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device); err != nil {
			t.Fatal(err)
		}
	}
	join(mac)
	var calls []licenceCall
	setup := &OwnerSetup{custody: f.c, transport: licenceProvider(t, f, asset, []string{"macOS"}, &calls, map[string]licenceCall{}), maxUnits: 1}
	sweep := func() {
		t.Helper()
		if err := setup.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	apiLimits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewCatalogueService(f.h.ApplicationPool(), apiLimits)
	if err != nil {
		t.Fatal(err)
	}

	sweep() // An authenticated catalogue observation of the Mac-only app.
	read, err := service.Read(f.ctx, f.session)
	if err != nil || len(read.Libraries) != 1 || read.Libraries[0].Asset.Snapshot == nil || len(read.Libraries[0].Asset.Snapshot.Rows) != 1 {
		t.Fatalf("catalogue after provider refresh = %+v, %v", read, err)
	}
	row := read.Libraries[0].Asset.Snapshot.Rows[0]
	if row.BundleIdentifier == nil || *row.BundleIdentifier != licenceFixtureBundle {
		t.Fatalf("catalogue has no verified bundle from the provider: %+v", row)
	}
	if err := service.ReplaceLicenceAssignment(f.ctx, f.session, f.unit.ID, asset.AdamID, asset.PricingParam, []string{group.String()}, true); err != nil {
		t.Fatalf("a Mac app was refused device licences: %v", err)
	}
	settle := func() {
		t.Helper()
		for range 4 {
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_licence_targets SET next_at=clock_timestamp()`); err != nil {
				t.Fatal(err)
			}
			sweep()
		}
	}
	settle()
	if len(calls) != 1 || calls[0] != (licenceCall{serial, Associate}) {
		t.Fatalf("the Mac's licence was not requested exactly once: %+v", calls)
	}
	if licence, err := f.licence(Assignment{asset.AdamID, asset.PricingParam, serial}); err != nil || !licence.Assigned {
		t.Fatalf("Apple's confirmation did not assign the Mac's licence: %+v %v", licence, err)
	}
	if count, payload := stores.queuedInstalls(t, mac); count != 1 {
		t.Fatalf("the licensed Mac has %d queued installs, want 1: %s", count, payload)
	}

	late := stores.seedInstallMac(t, "fixture-late-serial")
	direct := stores.seedInstallMac(t, "fixture-direct-serial")
	join(late)
	if err := service.SetDeviceAssignment(f.ctx, f.session, f.uid, asset, direct, true); err != nil {
		t.Fatal(err)
	}
	settle()
	allocations := map[string]int{}
	for _, call := range calls {
		if call.op != Associate {
			t.Fatalf("unexpected licence withdrawal during assignment: %+v", call)
		}
		allocations[call.serial]++
	}
	if len(allocations) != 3 || allocations[serial] != 1 || allocations["fixture-late-serial"] != 1 || allocations["fixture-direct-serial"] != 1 {
		t.Fatalf("licence allocations = %v, want one per device", allocations)
	}
	page, err := service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
	if err != nil || len(page.Devices) != 3 {
		t.Fatalf("assignment does not expose the three devices: %+v %v", page, err)
	}
	for _, device := range page.Devices {
		if device.Install == nil || device.Install.State != InstallQueued || device.Install.BundleIdentifier == nil || *device.Install.BundleIdentifier != licenceFixtureBundle {
			t.Fatalf("assignment install on %s = %+v", device.EnrolmentID, device.Install)
		}
		if count, _ := stores.queuedInstalls(t, device.EnrolmentID); count != 1 {
			t.Fatalf("device %s has %d commands, want exactly one", device.EnrolmentID, count)
		}
	}
	outcome, err := service.ReadDeviceInstalls(f.ctx, f.session, direct)
	if err != nil || len(outcome.Installs) != 1 || outcome.Installs[0].AdamID != asset.AdamID || outcome.Installs[0].State != InstallQueued {
		t.Fatalf("direct device outcome = %+v %v", outcome, err)
	}

	// Read the serving response shape so the same assertions run on the old code.
	status := func(id uuid.UUID, coverage, source string) {
		t.Helper()
		page, err := service.ReadDeviceInstalls(f.ctx, f.session, id)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Assignments []struct {
				UnitID       uuid.UUID
				AdamID       string
				PricingParam string
				Coverage     string
				Allocation   string
				Observation  *struct{ Source string }
			}
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		if coverage == "" {
			if wire.Assignments == nil || len(wire.Assignments) != 0 || len(page.Installs) != 0 {
				t.Fatalf("replacement or ineligible enrolment inherited app evidence: %s", raw)
			}
			return
		}
		if len(wire.Assignments) != 1 {
			t.Fatalf("want the one exact assignment on this Mac: %s", raw)
		}
		row := wire.Assignments[0]
		if row.UnitID != f.uid || row.AdamID != asset.AdamID || row.PricingParam != asset.PricingParam || row.Coverage != coverage || row.Allocation != "assigned" ||
			(source == "" && row.Observation != nil) || (source != "" && (row.Observation == nil || row.Observation.Source != source)) {
			t.Fatalf("want %s, assigned and observation %q: %s", coverage, source, raw)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	status(mac, "covered", "") // Queuing is not observation.
	exec(`UPDATE mdm_enrolment_queue SET state='acknowledged',updated_at=clock_timestamp() WHERE enrolment_id=$1`, mac)
	status(mac, "covered", "") // Nor is acknowledgement.
	inventory, queue := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
	VALUES($1,$1::uuid::text,'InstalledApplicationList',$2,clock_timestamp()+interval '1 hour')`, inventory, []byte("fixture inventory command"))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
	VALUES($1,$2,$3,2,'acknowledged')`, queue, mac, inventory)
	exec(`INSERT INTO mdm_catalogue_inventory_receipts(queue_id,enrolment_id,command_id,device_channel_id,authentication_generation,received_at,raw_payload)
	SELECT $1,e.id,$3,e.device_channel_id,d.authentication_generation,clock_timestamp(),$4
	FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, queue, mac, inventory,
		[]byte(`<plist version="1.0"><dict><key>InstalledApplicationList</key><array><dict><key>Identifier</key><string>`+licenceFixtureBundle+`</string></dict></array></dict></plist>`))
	status(mac, "covered", "inventory")

	// The live group changed but neither licence nor delivery workers ran.
	exec(`DELETE FROM device_group_enrolment_membership_spans WHERE group_id=$1 AND enrolment_id=$2`, group, mac)
	status(mac, "withdrawn", "inventory")
	exec(`UPDATE mdm_apps_books_installs SET retired_at=clock_timestamp() WHERE enrolment_id=$1`, mac)
	status(mac, "withdrawn", "inventory")
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE serial_number=$1`, serial)
	status(mac, "withdrawn", "") // Old-generation observations cannot survive rollover.
	exec(`DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, mac)
	status(mac, "", "")
	// Disable the old enrolment as a complete tuple before reusing its serial.
	exec(`UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, mac)
	status(stores.seedInstallMac(t, serial), "", "") // Reused serial is not assignment history.
}

// A request accepted before the licence plan became the only writer, whose
// notification never arrived, is polled to its outcome although no plan target
// holds it.
func TestUnownedPendingLicenceRequestIsPolledToItsOutcome(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	a := Assignment{asset.AdamID, asset.PricingParam, "fixture-unowned-serial"}
	var calls []licenceCall
	const event = "fixture-unowned-event"
	transport := licenceProvider(t, f, asset, []string{"iOS"}, &calls, map[string]licenceCall{event: {a.SerialNumber, Associate}})
	job := f.prepare(t, Associate, event, []Assignment{a})
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_jobs SET accepted_at=clock_timestamp()-interval '10 minutes' WHERE id=$1`, job); err != nil {
		t.Fatal(err)
	}
	setup := &OwnerSetup{custody: f.c, transport: transport, maxUnits: 1}
	if err := setup.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT state FROM mdm_apps_books_jobs WHERE id=$1`, job).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if licence, err := f.licence(a); err != nil || !licence.Assigned || state != "complete" {
		t.Fatalf("an unowned pending request was not polled to its outcome: job %s, licence %+v %v", state, licence, err)
	}
}

// Twenty stuck unowned licence jobs must back off rather than taking every poll
// slot and starving a newer unowned job.
func TestStuckUnownedLicenceJobsDoNotStarveNewerOnes(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	stuckEvents := map[string]bool{}
	for i := range unownedJobStatusPolls {
		event := fmt.Sprintf("fixture-stuck-event-%02d", i)
		stuckEvents[event] = true
		job := f.prepare(t, Associate, event, []Assignment{{asset.AdamID, asset.PricingParam, fmt.Sprintf("fixture-stuck-serial-%02d", i)}})
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_jobs SET accepted_at=clock_timestamp()-interval '20 minutes'+make_interval(secs=>$2) WHERE id=$1`, job, float64(i)); err != nil {
			t.Fatal(err)
		}
	}
	newerAssignment := Assignment{asset.AdamID, asset.PricingParam, "fixture-newer-serial"}
	const newerEvent = "fixture-newer-event"
	newerJob := f.prepare(t, Associate, newerEvent, []Assignment{newerAssignment})
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_jobs SET accepted_at=clock_timestamp()-interval '5 minutes' WHERE id=$1`, newerJob); err != nil {
		t.Fatal(err)
	}

	config := bytes.Replace(fixture(t, "service-config.json"), []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","clientConfig":`), 1)
	config = bytes.Replace(config, []byte(`"maxRequestPerSecond":8`), []byte(`"maxRequestPerSecond":64`), 1)
	respond := func(payload []byte) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(payload))}, nil
	}
	var stuckPolls, newerPolls int
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/mdm/v2/service/config" {
			return respond(config)
		}
		body := map[string]any{"uId": f.unit.UID, "mdmInfo": f.unit.MdmInfo}
		switch r.URL.Path {
		case "/mdm/v2/assets":
			body["currentPageIndex"], body["totalPages"], body["size"], body["versionId"] = 0, 1, 1, "fixture-asset-page"
			body["unlimitedAssets"] = []any{map[string]any{"adamId": asset.AdamID, "pricingParam": asset.PricingParam, "productType": "App", "deviceAssignable": true, "revocable": true, "supportedPlatforms": []string{"iOS"}}}
		case "/mdm/v2/status":
			event := r.URL.Query().Get("eventId")
			switch {
			case stuckEvents[event]:
				stuckPolls++
				body["eventType"], body["eventStatus"], body["numRequested"], body["numCompleted"] = Associate, "PENDING", 1, 0
			case event == newerEvent:
				newerPolls++
				body["eventType"], body["eventStatus"], body["numRequested"], body["numCompleted"] = Associate, "COMPLETE", 1, 1
			default:
				t.Fatalf("unexpected polled event: %q", event)
			}
		default:
			t.Fatalf("unexpected provider path: %q", r.URL.Path)
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return respond(raw)
	})

	setup := &OwnerSetup{custody: f.c, transport: transport, maxUnits: 1}
	for range 2 {
		if err := setup.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	var state string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT state FROM mdm_apps_books_jobs WHERE id=$1`, newerJob).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if licence, err := f.licence(newerAssignment); err != nil || !licence.Assigned || state != "complete" || newerPolls != 1 || stuckPolls != unownedJobStatusPolls {
		t.Fatalf("newer unowned job was starved: state=%s licence=%+v err=%v stuckPolls=%d newerPolls=%d", state, licence, err, stuckPolls, newerPolls)
	}
}

// A persistently pending unowned licence job backs off in powers of two of
// CatalogueRefreshInterval and stops being polled once it reaches the poll cap.
func TestUnownedLicencePollBacksOffAndStopsAtPollCap(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	const event = "fixture-capped-event"
	job := f.prepare(t, Associate, event, []Assignment{{asset.AdamID, asset.PricingParam, "fixture-capped-serial"}})
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_jobs SET accepted_at=clock_timestamp()-interval '10 minutes' WHERE id=$1`, job); err != nil {
		t.Fatal(err)
	}
	config := bytes.Replace(fixture(t, "service-config.json"), []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","clientConfig":`), 1)
	respond := func(payload []byte) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(payload))}, nil
	}
	polls := 0
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/mdm/v2/service/config" {
			return respond(config)
		}
		body := map[string]any{"uId": f.unit.UID, "mdmInfo": f.unit.MdmInfo}
		switch r.URL.Path {
		case "/mdm/v2/assets":
			body["currentPageIndex"], body["totalPages"], body["size"], body["versionId"] = 0, 1, 1, "fixture-asset-page"
			body["unlimitedAssets"] = []any{map[string]any{"adamId": asset.AdamID, "pricingParam": asset.PricingParam, "productType": "App", "deviceAssignable": true, "revocable": true, "supportedPlatforms": []string{"iOS"}}}
		case "/mdm/v2/status":
			polls++
			body["eventType"], body["eventStatus"], body["numRequested"], body["numCompleted"] = Associate, "PENDING", 1, 0
		default:
			t.Fatalf("unexpected provider path: %q", r.URL.Path)
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return respond(raw)
	})

	clock := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	setup := &OwnerSetup{custody: f.c, transport: transport, maxUnits: 1, now: func() time.Time { return clock }}
	interval := CatalogueRefreshInterval()
	poll := func() {
		t.Helper()
		if err := setup.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
	}

	poll()
	if polls != 1 {
		t.Fatalf("polls after first pass = %d, want 1", polls)
	}
	// One refresh interval later the job is still in its 2x backoff window.
	clock = clock.Add(interval)
	poll()
	if polls != 1 {
		t.Fatalf("job polled before backoff expired: polls = %d, want 1", polls)
	}
	// At 2x interval it is polled a second time and backs off to 4x.
	clock = clock.Add(interval)
	poll()
	if polls != 2 {
		t.Fatalf("polls after first backoff elapsed = %d, want 2", polls)
	}
	clock = clock.Add(3 * interval)
	poll()
	if polls != 2 {
		t.Fatalf("job polled before second backoff expired: polls = %d, want 2", polls)
	}
	// Advancing well past every backoff stops once limits.LicencePolls is hit.
	for range limits.LicencePolls + 3 {
		clock = clock.Add(24 * time.Hour)
		poll()
	}
	if polls != limits.LicencePolls {
		t.Fatalf("polls after exceeding cap = %d, want %d", polls, limits.LicencePolls)
	}
}

func TestMacGroupLicenceSurvivesSweepCancellation(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	const serial = "fixture-interrupted-mac"
	stores := catalogueStoreFixture{ledgerFixture: f.ledgerFixture, session: f.session}
	group := stores.seedGroup(t, "Interrupted licence group")
	mac := stores.seedInstallMac(t, serial)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, mac); err != nil {
		t.Fatal(err)
	}
	apiLimits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewCatalogueService(f.h.ApplicationPool(), apiLimits)
	if err != nil {
		t.Fatal(err)
	}
	setGroups := func(groups ...string) {
		t.Helper()
		allocate := true
		if err := service.ReplaceInstallAssignment(f.ctx, f.session, f.unit.ID, asset.AdamID, asset.PricingParam, groups, &allocate, "required", nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	var calls []licenceCall
	provider := licenceProvider(t, f, asset, []string{"macOS"}, &calls, map[string]licenceCall{})
	sweep := func(interrupt string, loseReply bool) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_licence_targets SET next_at=clock_timestamp() WHERE enrolment_id=$1`, mac); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		transport := roundTrip(func(r *http.Request) (*http.Response, error) {
			response, err := provider.RoundTrip(r)
			if r.URL.Path == interrupt && err == nil {
				cancel()
				if loseReply {
					_ = response.Body.Close()
					return nil, context.Canceled
				}
			}
			return response, err
		})
		setup := &OwnerSetup{custody: f.c, transport: transport, maxUnits: 1}
		err := setup.Reconcile(ctx)
		if interrupt == "" && err != nil {
			t.Fatal(err)
		}
		if interrupt != "" && ctx.Err() != context.Canceled {
			t.Fatalf("sweep never reached %s", interrupt)
		}
	}
	sweep("", false)
	setGroups(group.String())
	sweep("/mdm/v2/assets/associate", false)
	page, err := service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
	if err != nil || len(page.Devices) != 1 {
		t.Fatalf("assignment read after interruption: %+v %v", page, err)
	}
	if request := page.Devices[0].Request; request == nil || request.State != "pending" {
		t.Fatalf("cancelled sweep lost the accepted licence event: %+v", request)
	}
	for range 3 {
		sweep("", false)
	}
	if count, _ := stores.queuedInstalls(t, mac); count != 1 || len(calls) != 1 || calls[0] != (licenceCall{serial, Associate}) {
		t.Fatalf("resumed assignment: installs=%d calls=%+v", count, calls)
	}

	// Cancellation before the release POST leaves a known unsent reservation.
	setGroups()
	sweep("/mdm/v2/client/config", true)
	if len(calls) != 1 {
		t.Fatalf("cancelled preflight sent a release: %+v", calls)
	}
	for range 3 {
		sweep("", false)
	}
	if len(calls) != 2 || calls[1] != (licenceCall{serial, Disassociate}) {
		t.Fatalf("unsent release did not resume exactly once: %+v", calls)
	}
	if licence, err := f.licence(Assignment{asset.AdamID, asset.PricingParam, serial}); err != nil || licence.Assigned || licence.Uncertain {
		t.Fatalf("release not confirmed: %+v %v", licence, err)
	}

	// Losing a POST reply is different: the provider may have acted.
	setGroups(group.String())
	sweep("/mdm/v2/assets/associate", true)
	for range 3 {
		sweep("", false)
	}
	page, err = service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
	if err != nil || len(page.Devices) != 1 || page.Devices[0].LicenceAutomation != "licence-outcome-unknown" || len(calls) != 3 {
		t.Fatalf("ambiguous allocation must not be replayed: %+v %+v %v", calls, page, err)
	}
}

// An iOS-only app in a group containing a Mac gets no device licence or install
// on the Mac.
func TestLicencePlanRefusesAnIOSOnlyAppOnAMac(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	const serial = "fixture-mac-ios-only"
	stores := catalogueStoreFixture{ledgerFixture: f.ledgerFixture, session: f.session}
	group := stores.seedGroup(t, "Mac iOS-only group")
	mac, channel := uuid.New(), "apps-mac-ios-only-"+uuid.NewString()
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'macos','Mac','macOS','15.7',$2,$3)`, []any{channel, uuid.New(), serial}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, []any{mac, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{mac}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, []any{group, mac}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, query.sql, query.args...); err != nil {
			t.Fatal(err)
		}
	}
	var calls []licenceCall
	setup := &OwnerSetup{custody: f.c, transport: licenceProvider(t, f, asset, []string{"iOS"}, &calls, map[string]licenceCall{}), maxUnits: 1}
	apiLimits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewCatalogueService(f.h.ApplicationPool(), apiLimits)
	if err != nil {
		t.Fatal(err)
	}
	if err := setup.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := service.ReplaceLicenceAssignment(f.ctx, f.session, f.unit.ID, asset.AdamID, asset.PricingParam, []string{group.String()}, true); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_licence_targets SET next_at=clock_timestamp()`); err != nil {
			t.Fatal(err)
		}
		if err := setup.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("an iOS-only app requested a licence for a Mac: %+v", calls)
	}
	page, err := service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
	if err != nil || len(page.Devices) != 1 || page.Devices[0].Licence != "unrecorded" || page.Devices[0].LicenceAutomation != "asset-unavailable" {
		t.Fatalf("Mac assignment device state = %+v %v", page, err)
	}
	// A previously confirmed licence is not platform evidence. The delivery
	// worker must still refuse this app after a licence enters the ledger.
	const event = "fixture-event-preexisting"
	f.prepare(t, Associate, event, []Assignment{{asset.AdamID, asset.PricingParam, serial}})
	body, err := json.Marshal(map[string]any{
		"uId": f.unit.UID, "mdmInfo": f.unit.MdmInfo,
		"eventType": Associate, "eventStatus": "COMPLETE", "numRequested": 1, "numCompleted": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.tx(func(tx pgx.Tx) error { return ApplyStatusTx(f.ctx, tx, f.uid, event, body) }); err != nil {
		t.Fatal(err)
	}
	if err := setup.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	if count, _ := stores.queuedInstalls(t, mac); count != 0 {
		t.Fatalf("an iOS-only app queued %d installs on a Mac with a confirmed licence", count)
	}
	page, err = service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
	if err != nil || len(page.Devices) != 1 || page.Devices[0].Install == nil || page.Devices[0].Install.State != InstallBlocked || page.Devices[0].Install.Reason == nil || *page.Devices[0].Install.Reason != "asset-platform-unsupported" {
		t.Fatalf("Mac assignment did not explain why the licensed app was blocked: %+v %v", page, err)
	}
}

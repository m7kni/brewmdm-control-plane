package appsbooks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// The licence plan is the one writer of Apps and Books licence requests on the
// shared ledger (#2896); the install producer (#3338) only installs where the
// ledger shows a licence. An assignment without a licence plan sends nothing to
// Apple even once its bundle identifier is verified. With a plan, each device
// gets exactly one allocation, the install follows Apple's confirmation, and
// withdrawing the groups releases the licence the plan allocated.
func TestInstallProducerLeavesLicenceRequestsToTheLicencePlan(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	const bundle, serial = "app.example.fixture", "fixture-licence-owner"
	stores := catalogueStoreFixture{ledgerFixture: f.ledgerFixture, session: f.session}
	group := stores.seedGroup(t, "Licence owner group")
	device := stores.seedInstallDevice(t, serial)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device); err != nil {
		t.Fatal(err)
	}

	type submitted struct {
		serial string
		op     Operation
	}
	var calls []submitted
	pending := map[string]submitted{}
	config := bytes.Replace(fixture(t, "service-config.json"), []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","clientConfig":`), 1)
	respond := func(payload []byte) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(payload))}, nil
	}
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/mdm/v2/service/config" {
			return respond(config)
		}
		body := map[string]any{"uId": f.unit.UID, "mdmInfo": f.unit.MdmInfo}
		switch r.URL.Path {
		case "/mdm/v2/client/config":
			body["tokenExpirationDate"] = f.providerExpiry.Format(time.RFC3339)
		case "/mdm/v2/assets":
			body["currentPageIndex"], body["totalPages"], body["size"], body["versionId"] = 0, 1, 1, "fixture-asset-page"
			body["unlimitedAssets"] = []any{map[string]any{"adamId": asset.AdamID, "pricingParam": asset.PricingParam, "productType": "App", "deviceAssignable": true, "revocable": true, "supportedPlatforms": []string{"iOS"}}}
		case "/mdm/v2/assets/associate", "/mdm/v2/assets/disassociate":
			var request ManageRequest
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Assets) != 1 || request.Assets[0] != asset || len(request.SerialNumbers) != 1 {
				t.Fatal("Apple request did not carry the exact asset and one device")
			}
			op := Associate
			if r.URL.Path == "/mdm/v2/assets/disassociate" {
				op = Disassociate
			}
			call := submitted{request.SerialNumbers[0], op}
			calls = append(calls, call)
			event := fmt.Sprintf("fixture-owner-event-%d", len(calls))
			pending[event] = call
			body["eventId"] = event
		case "/mdm/v2/status":
			call, ok := pending[r.URL.Query().Get("eventId")]
			if !ok {
				t.Fatal("polled an event not accepted by the provider")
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
	apiLimits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewCatalogueService(f.h.ApplicationPool(), apiLimits)
	if err != nil {
		t.Fatal(err)
	}
	setup := &OwnerSetup{custody: f.c, transport: transport, maxUnits: 1}
	sweep := func() {
		t.Helper()
		if err := setup.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	due := func() {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_licence_targets SET next_at=clock_timestamp()`); err != nil {
			t.Fatal(err)
		}
	}
	setGroups := func(groups ...uuid.UUID) {
		t.Helper()
		ids := make([]string, 0, len(groups))
		for _, id := range groups {
			ids = append(ids, id.String())
		}
		if err := service.ReplaceLicenceAssignment(f.ctx, f.session, f.unit.ID, asset.AdamID, asset.PricingParam, ids, true); err != nil {
			t.Fatal(err)
		}
	}

	sweep() // An authenticated catalogue observation first.
	if err := service.ReplaceAssignment(f.ctx, f.session, f.unit.ID, asset.AdamID, asset.PricingParam, []string{group.String()}); err != nil {
		t.Fatal(err)
	}
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: asset.AdamID, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	sweep()
	sweep()
	if len(calls) != 0 {
		t.Fatalf("an assignment without a licence plan sent licence requests to Apple: %+v", calls)
	}
	if states := stores.installStates(t); states[device] != InstallAwaitingLicence {
		t.Fatalf("an unlicensed install reads %v", states)
	}

	setGroups(group)
	for range 4 {
		due()
		sweep()
	}
	if len(calls) != 1 || calls[0] != (submitted{serial, Associate}) {
		t.Fatalf("the device's licence was not requested exactly once: %+v", calls)
	}
	if licence, err := f.licence(Assignment{asset.AdamID, asset.PricingParam, serial}); err != nil || !licence.Assigned {
		t.Fatalf("Apple's confirmation did not assign the licence: %+v %v", licence, err)
	}
	if count, _ := stores.queuedInstalls(t, device); count != 1 {
		t.Fatalf("the licensed device has %d queued installs, want 1", count)
	}

	setGroups()
	for range 2 {
		due()
		sweep()
	}
	if len(calls) != 2 || calls[1] != (submitted{serial, Disassociate}) {
		t.Fatalf("withdrawing the groups did not release the licence the plan allocated: %+v", calls)
	}
}

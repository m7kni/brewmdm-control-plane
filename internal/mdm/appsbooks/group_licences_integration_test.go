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
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestGroupDeviceLicenceAssignmentReconcilesApple(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	groupFixture := catalogueStoreFixture{ledgerFixture: f.ledgerFixture, session: f.session}
	primary := groupFixture.seedGroup(t, "Device licensing group")
	overlap := groupFixture.seedGroup(t, "Overlapping licensing group")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	seed := func(serial string, rights int64, groups ...uuid.UUID) uuid.UUID {
		t.Helper()
		id := uuid.New()
		channel := "fixture-" + id.String()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'ios','iPhone','iOS','17.2',$2,$3)`, channel, uuid.New(), serial)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, id, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, rights)
		for _, g := range groups {
			exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, g, id)
		}
		return id
	}
	const managedSerial, importedSerial, retrySerial = "fixture-managed", "fixture-imported", "fixture-retry"
	managed := seed(managedSerial, 8191, primary, overlap)
	seed(importedSerial, 8191, primary)
	blocked := seed("fixture-blocked", 1, primary)
	retry := seed(retrySerial, 8191, primary)
	seed("fixture-not-in-group", 8191)
	imported := f.prepare(t, Associate, "fixture-historic", []Assignment{{asset.AdamID, asset.PricingParam, importedSerial}})
	if err := f.tx(func(tx pgx.Tx) error {
		if err := confirmAssignment(f.ctx, tx, f.uid, imported, Associate, Assignment{asset.AdamID, asset.PricingParam, importedSerial}); err != nil {
			return err
		}
		return finishJob(f.ctx, tx, imported)
	}); err != nil {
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
		if r.Header.Get("Authorization") != "Bearer constructed-token" {
			t.Fatal("request lacked the active location token")
		}
		body := map[string]any{"uId": f.unit.UID, "mdmInfo": f.unit.MdmInfo}
		switch r.URL.Path {
		case "/mdm/v2/client/config":
			if r.Method != http.MethodGet {
				t.Fatal("licensing tried to rewrite the location claim")
			}
			body["tokenExpirationDate"] = f.providerExpiry.Format(time.RFC3339)
		case "/mdm/v2/assets":
			body["currentPageIndex"], body["totalPages"], body["size"], body["versionId"] = 0, 1, 1, "fixture-asset-page"
			body["unlimitedAssets"] = []any{map[string]any{"adamId": asset.AdamID, "pricingParam": asset.PricingParam, "productType": "App", "deviceAssignable": true, "revocable": true, "supportedPlatforms": []string{"iOS"}}}
		case "/mdm/v2/assets/associate", "/mdm/v2/assets/disassociate":
			var request ManageRequest
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Assets) != 1 || request.Assets[0] != asset || len(request.SerialNumbers) != 1 {
				t.Fatal("Apple request did not carry the exact asset and one device")
			}
			serial := request.SerialNumbers[0]
			op := Associate
			if r.URL.Path == "/mdm/v2/assets/disassociate" {
				op = Disassociate
			}
			if serial != managedSerial && (serial != retrySerial || op != Associate) {
				t.Fatalf("unintended Apple mutation: %s %s", op, serial)
			}
			var reserved bool
			if err := f.h.ApplicationPool().QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_jobs j JOIN mdm_apps_books_job_assignments a ON a.job_id=j.id WHERE j.unit_id=$1 AND j.state='prepared' AND j.operation=$2 AND a.adam_id=$3 AND a.pricing_param=$4 AND a.serial_number=$5)`, f.uid, op, asset.AdamID, asset.PricingParam, serial).Scan(&reserved); err != nil || !reserved {
				t.Fatalf("Apple request lacked a committed reservation: %v", err)
			}
			call := submitted{serial, op}
			calls = append(calls, call)
			event := fmt.Sprintf("fixture-event-%d", len(calls))
			pending[event] = call
			body["eventId"] = event
		case "/mdm/v2/status":
			call, ok := pending[r.URL.Query().Get("eventId")]
			if !ok {
				t.Fatal("polled an event not accepted by the provider")
			}
			body["eventType"], body["eventStatus"], body["numRequested"], body["numCompleted"] = call.op, "COMPLETE", 1, 1
			if call.serial == retrySerial {
				body["eventStatus"], body["numCompleted"] = "FAILED", 0
				body["failures"] = []any{map[string]any{"errorNumber": 9709, "errorInfo": map[string]any{"assets": []Asset{asset}, "serialNumbers": []string{retrySerial}}}}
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
	due := func() { t.Helper(); exec(`UPDATE mdm_apps_books_licence_targets SET next_at=clock_timestamp()`) }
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
	get := func(id uuid.UUID) AssignmentDevice {
		t.Helper()
		page, err := service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range page.Devices {
			if d.EnrolmentID == id {
				return d
			}
		}
		t.Fatal("missing device readback")
		return AssignmentDevice{}
	}

	sweep() // Start with an authenticated catalogue observation.
	if err := service.ReplaceAssignment(f.ctx, f.session, f.unit.ID, asset.AdamID, asset.PricingParam, []string{primary.String()}); err != nil {
		t.Fatal(err)
	}
	sweep()
	if len(calls) != 0 {
		t.Fatal("recorded-only assignment triggered Apple")
	}
	setGroups(primary, overlap)
	sweep()
	if len(calls) != 2 {
		t.Fatalf("explicit group licence plan sent %d allocations, want 2", len(calls))
	}
	if d := get(managed); d.Licence != "unrecorded" || d.Request == nil || d.Request.State != "pending" {
		t.Fatalf("acceptance was mistaken for an assigned licence: %+v", d)
	}
	if d := get(blocked); d.LicenceAutomation != "install-right-missing" || d.Request != nil {
		t.Fatalf("device without installed right was not refused: %+v", d)
	}
	sweep()
	if len(calls) != 2 {
		t.Fatal("retry bypassed its cooldown")
	}
	for i := 0; i < 2*limits.LicenceAttempts; i++ {
		due()
		sweep()
	}
	if d := get(managed); d.Licence != "assigned" || d.Request == nil || d.Request.State != "confirmed" {
		t.Fatalf("missing Apple confirmation: %+v", d)
	}
	if d := get(retry); d.LicenceAutomation != "retry-exhausted" || d.Request == nil || d.Request.State != "failed" {
		t.Fatalf("exact transient failure did not reach the bounded retry outcome: %+v", d)
	}
	if len(calls) != 1+limits.LicenceAttempts {
		t.Fatalf("unexpected allocation count: %d", len(calls))
	}

	setGroups(overlap)
	due()
	sweep()
	if len(calls) != 1+limits.LicenceAttempts {
		t.Fatal("overlapping group removal or an imported licence triggered withdrawal")
	}
	setGroups()
	due()
	sweep()
	if len(calls) != 2+limits.LicenceAttempts || calls[len(calls)-1] != (submitted{managedSerial, Disassociate}) {
		t.Fatalf("withdrawal did not release only its own licence: %+v", calls)
	}
	if l, err := f.licence(Assignment{asset.AdamID, asset.PricingParam, managedSerial}); err != nil || !l.Assigned {
		t.Fatalf("accepted release cleared the licence early: %+v %v", l, err)
	}
	due()
	sweep()
	if d := get(managed); d.Licence != "released" || d.Request == nil || d.Request.State != "confirmed" {
		t.Fatalf("missing Apple release confirmation: %+v", d)
	}
	if l, err := f.licence(Assignment{asset.AdamID, asset.PricingParam, importedSerial}); err != nil || !l.Assigned {
		t.Fatalf("imported licence was not preserved: %+v %v", l, err)
	}
	// A Mac that re-enrols under a serial whose old enrolment was withdrawn after
	// spent attempts must not be blocked by that settled, unsuccessful target.
	exec(`DELETE FROM device_group_enrolment_membership_spans WHERE enrolment_id=$1`, retry)
	exec(`UPDATE mdm_devices SET serial_number='fixture-retired' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, retry)
	reenrolled := seed(retrySerial, 8191, primary)
	setGroups(primary)
	for i := 0; i < 3; i++ {
		due()
		sweep()
	}
	if d := get(reenrolled); d.LicenceAutomation == "licence-conflict" || d.Request == nil {
		t.Fatalf("withdrawn target kept its reservation against the re-enrolled Mac: %+v", d)
	}
	var installations int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_commands WHERE request_type='InstallApplication')+(SELECT count(*) FROM mdm_declarations WHERE declaration_type='com.apple.configuration.app.managed')`).Scan(&installations); err != nil || installations != 0 {
		t.Fatalf("licensing was not separate from installation: %d %v", installations, err)
	}
}

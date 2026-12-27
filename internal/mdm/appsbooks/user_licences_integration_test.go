package appsbooks

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// seedUserEnrolment adds a personal iPhone whose enrolment profile was issued to
// the Managed Apple Account.
func (f ledgerFixture) seedUserEnrolment(t *testing.T, account string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	channel := "fixture-personal-" + id.String()
	certificate, challenge := sha256.Sum256([]byte("certificate "+channel)), sha256.Sum256([]byte("challenge "+channel))
	if err := pgx.BeginFunc(f.ctx, f.h.AdminPool(), func(tx pgx.Tx) error {
		for _, row := range []struct {
			sql  string
			args []any
		}{
			// The sign-in and certificate issuance behind these rows have their own tests.
			{`SET LOCAL session_replication_role = replica`, nil},
			{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'ios','iPhone','iOS','18.1',$2)`, []any{channel, uuid.New()}},
			{`INSERT INTO mdm_channel_identity_namespaces(device_channel_id,namespace) VALUES($1,'user-enrollment')`, []any{channel}},
			{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'user-enrollment-device',true,1,'fixture.topic','fixture-magic','aa',false)`, []any{id, channel}},
			{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_kind,rights_mask) VALUES($1,'fixed-user-enrollment',0)`, []any{id}},
			{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, []any{channel, certificate[:]}},
			{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{certificate[:], challenge[:]}},
			{`INSERT INTO mdm_account_driven_issuances(challenge_sha256,rights_kind,rights_mask,ceremony_id,mode,account,oidc_identity_id,user_id) VALUES($1,'fixed-user-enrollment',0,$2,'BYOD',$3,$4,$5)`, []any{challenge[:], uuid.New(), account, uuid.New(), uuid.New()}},
		} {
			if _, err := tx.Exec(f.ctx, row.sql, row.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// On a User Enrolment each assigned app is licensed to the person: BrewMDM
// registers the Managed Apple Account, waits for Apple to associate it, assigns
// one licence for all of the person's devices, installs with PurchaseMethod 1,
// and releases each licence when its last assignment or enrolment goes away.
func TestAssignedAppsAreLicensedToThePersonOnUserEnrolment(t *testing.T) {
	f := newCustodyFixture(t)
	f.activate(t, 0)
	const bundle, managementApp, account = "app.example.other", "app.example.management", "person@example.test"
	asset, other := Asset{AdamID: "123456", PricingParam: "STDQ"}, Asset{AdamID: "654321", PricingParam: "STDQ"}
	groups := catalogueStoreFixture{ledgerFixture: f.ledgerFixture, session: f.session}
	group := groups.seedGroup(t, "Personal devices")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for adam, bundle := range map[string]string{asset.AdamID: bundle, other.AdamID: managementApp} {
		if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: adam, BundleID: bundle, Name: "Fixture", Kind: "iosSoftware"}); err != nil {
			t.Fatal(err)
		}
	}
	phone, second := f.seedUserEnrolment(t, account), f.seedUserEnrolment(t, account)
	for _, enrolment := range []uuid.UUID{phone, second} {
		exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, enrolment)
	}

	var licences []Operation
	wantAsset := asset
	var created, status string
	config := fixture(t, "service-config.json")
	config = bytes.Replace(config, []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","getUsers":"https://vpp.itunes.apple.com/mdm/v2/users","createUsers":"https://vpp.itunes.apple.com/mdm/v2/users/create","clientConfig":`), 1)
	config = bytes.Replace(config, []byte(`"maxAssets":`), []byte(`"maxUsers":100,"maxClientUserIds":1000,"maxAssets":`), 1)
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
			body["currentPageIndex"], body["totalPages"], body["size"], body["versionId"] = 0, 1, 2, "fixture-asset-page"
			var assets []any
			for _, listed := range []Asset{asset, other} {
				assets = append(assets, map[string]any{"adamId": listed.AdamID, "pricingParam": listed.PricingParam, "productType": "App", "deviceAssignable": true, "revocable": true, "supportedPlatforms": []string{"iOS"}})
			}
			body["unlimitedAssets"] = assets
		case "/mdm/v2/users":
			users := []any{}
			if status != "" {
				users = append(users, map[string]any{"clientUserId": created, "status": status})
			}
			if id := r.URL.Query().Get("clientUserId"); id == "" || created != "" && id != created || r.URL.Query().Get("activeOnly") != "true" {
				t.Fatalf("the user read is not for one active user: %s", r.URL.RawQuery)
			}
			body["users"] = users
		case "/mdm/v2/users/create":
			var request map[string][]map[string]string
			if created != "" || json.NewDecoder(r.Body).Decode(&request) != nil || len(request["users"]) != 1 {
				t.Fatal("one person was not registered exactly once")
			}
			// Nothing but the account and an opaque identifier goes to Apple.
			user := request["users"][0]
			created, status = user["clientUserId"], userRegistered
			if _, err := uuid.Parse(created); err != nil || user["managedAppleId"] != account || len(user) != 2 {
				t.Fatal("the registration does not hold the account and an opaque identifier alone")
			}
			body["eventId"] = "fixture-event-user"
		case "/mdm/v2/assets/associate", "/mdm/v2/assets/disassociate":
			var request struct {
				Assets        []Asset
				ClientUserIDs []string `json:"clientUserIds"`
				SerialNumbers []string
			}
			if json.NewDecoder(r.Body).Decode(&request) != nil || !slices.Equal(request.Assets, []Asset{wantAsset}) || created == "" || !slices.Equal(request.ClientUserIDs, []string{created}) || request.SerialNumbers != nil {
				t.Fatalf("the licence request is not for the expected app and the person: %+v", request)
			}
			operation := Associate
			if r.URL.Path == "/mdm/v2/assets/disassociate" {
				operation = Disassociate
			}
			licences = append(licences, operation)
			body["eventId"] = fmt.Sprintf("fixture-event-%d", len(licences))
		case "/mdm/v2/status":
			body["eventType"], body["eventStatus"], body["numRequested"], body["numCompleted"] = licences[len(licences)-1], "COMPLETE", 1, 1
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
	// Every sweep finds each user and licence due.
	sweep := func() {
		t.Helper()
		exec(`UPDATE mdm_apps_books_users SET next_at=clock_timestamp()`)
		exec(`UPDATE mdm_apps_books_licence_targets SET next_at=clock_timestamp()`)
		if err := setup.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	read := func(asset Asset, enrolment uuid.UUID) AssignmentDevice {
		t.Helper()
		page, err := service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, device := range page.Devices {
			if device.EnrolmentID == enrolment {
				return device
			}
		}
		t.Fatal("missing device readback")
		return AssignmentDevice{}
	}

	sweep() // The catalogue observation that licensing needs.
	// No management app is configured or assigned.
	if err := service.ReplaceLicenceAssignment(f.ctx, f.session, f.unit.ID, asset.AdamID, asset.PricingParam, []string{group.String()}, true); err != nil {
		t.Fatal(err)
	}
	sweep()
	sweep()
	if created == "" || len(licences) != 0 {
		t.Fatalf("before Apple associated the account: registered %v, licence requests %v", created != "", licences)
	}
	if device := read(asset, phone); device.LicenceAutomation != managedAccountPending {
		t.Fatalf("an account Apple has not associated reads %+v", device)
	}

	// A later assignment must also restart a personal install that ran out of retries.
	var refused uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `UPDATE mdm_apps_books_installs SET refusal='licence-failed'
 WHERE enrolment_id=$1 AND retired_at IS NULL RETURNING id`, phone).Scan(&refused); err != nil {
		t.Fatal(err)
	}
	status = userAssociated
	for range 4 {
		sweep()
	}
	if !slices.Equal(licences, []Operation{Associate}) {
		t.Fatalf("one person's two iPhones sent %v, want one licence", licences)
	}
	for _, enrolment := range []uuid.UUID{phone, second} {
		if device := read(asset, enrolment); device.Licence != "assigned" || device.LicenceAutomation != "assigned" {
			t.Fatalf("a personal iPhone does not read as licensed: %+v", device)
		}
	}

	groups.syncInstalls(t)
	target := installTarget{Enrolment: phone, Adam: asset.AdamID, Pricing: asset.PricingParam, Serial: created, Bundle: bundle}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1 AND retired_at IS NULL`, phone).Scan(&target.ID); err != nil {
		t.Fatalf("a personal iPhone does not have the required app to install: %v", err)
	}
	var separate bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT i.serial_number IS NULL AND to_jsonb(i)->>'client_user_id'=$2
 FROM mdm_apps_books_installs i WHERE id=$1`, target.ID, created).Scan(&separate); err != nil || !separate {
		t.Fatalf("the personal install must keep its licence user out of the serial number: %v", err)
	}
	installs, err := service.ReadDeviceInstalls(f.ctx, f.session, phone)
	if err != nil || target.ID != refused || len(installs.Installs) != 1 || installs.Installs[0].State != "install-queued" {
		t.Fatalf("a licensed personal install must be queued by the licence sweep: %+v, %v", installs.Installs, err)
	}
	if err := queueInstall(f.ctx, f.h.ApplicationPool(), f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, payload := groups.queuedInstalls(t, phone); count != 1 || !strings.Contains(payload, "<integer>123456</integer>") || !strings.Contains(payload, "<key>PurchaseMethod</key>") {
		t.Fatalf("queued installs = %d, payload %s", count, payload)
	}

	// A second, direct assignment shares the registration but not the licence.
	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
VALUES('mdm.managementApp.bundleId',to_jsonb($1::text),1,$2,$3,clock_timestamp())`, managementApp, f.session.UserID, f.session.ID)
	wantAsset = other
	for _, assigned := range []bool{true, false} {
		if err := service.SetDeviceAssignment(f.ctx, f.session, f.uid, other, phone, assigned); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			sweep()
		}
		want := "released"
		if assigned {
			want = "assigned"
		}
		if device := read(other, phone); device.Licence != want {
			t.Fatalf("direct assignment: got %+v, want %s", device, want)
		}
		if device := read(asset, phone); device.Licence != "assigned" {
			t.Fatalf("the original app lost its licence: %+v", device)
		}
	}
	wantAsset = asset
	exec(`DELETE FROM device_group_enrolment_membership_spans WHERE enrolment_id=$1`, phone)
	sweep()
	sweep()
	if !slices.Equal(licences, []Operation{Associate, Associate, Disassociate}) {
		t.Fatal("the person's licence was released while another of their iPhones needs it")
	}
	exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, second)
	for range 3 {
		sweep()
	}
	if !slices.Equal(licences, []Operation{Associate, Associate, Disassociate, Disassociate}) {
		t.Fatalf("after the last iPhone left: %v", licences)
	}
}

// Apple names a user or a device in an assignment. One that names both has no
// single holder and is refused.
func TestAssignmentReadsOneLicenceHolder(t *testing.T) {
	for raw, want := range map[string]string{
		`{"adamId":"1","pricingParam":"STDQ","serialNumber":"fixture"}`:                       "fixture",
		`{"adamId":"1","pricingParam":"STDQ","clientUserId":"fixture-user"}`:                  "fixture-user",
		`{"adamId":"1","pricingParam":"STDQ"}`:                                                "",
		`{"adamId":"1","pricingParam":"STDQ","serialNumber":"fixture","clientUserId":"user"}`: "",
	} {
		var assignment Assignment
		if err := json.Unmarshal([]byte(raw), &assignment); err != nil || assignment.SerialNumber != want || assignment.valid() != (want != "") {
			t.Errorf("%s: %+v %v", raw, assignment, err)
		}
	}
}

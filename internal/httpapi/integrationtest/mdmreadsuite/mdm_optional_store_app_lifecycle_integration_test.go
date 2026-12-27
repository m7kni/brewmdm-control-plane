package mdmreadsuite

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// optionalAppsProvider is a constructed Apps and Books service: one location
// with one unlimited iOS app, which accepts and completes a device licence and
// accepts its release.
type optionalAppsProvider struct {
	t        *testing.T
	config   []byte
	expiry   time.Time
	claim    *appsbooks.MdmInfo
	library  string
	released int
}

func (p *optionalAppsProvider) RoundTrip(request *http.Request) (*http.Response, error) {
	body := map[string]any{"uId": p.library, "locationName": "Fixture Campus", "tokenExpirationDate": p.expiry.Format(time.RFC3339)}
	switch request.URL.Path {
	case "/mdm/v2/service/config":
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(p.config))}, nil
	case "/mdm/v2/client/config":
		if request.Method == http.MethodPost {
			var posted struct {
				MdmInfo *appsbooks.MdmInfo `json:"mdmInfo"`
			}
			if err := json.NewDecoder(request.Body).Decode(&posted); err != nil {
				p.t.Error(err)
			}
			p.claim = posted.MdmInfo
		}
	case "/mdm/v2/assets":
		for key, value := range map[string]any{"currentPageIndex": 0, "totalPages": 1, "size": 1, "versionId": "fixture-assets", "unlimitedAssets": []any{map[string]any{"adamId": "321654", "pricingParam": "STDQ", "productType": "App", "deviceAssignable": true, "revocable": true, "supportedPlatforms": []string{"iOS"}}}} {
			body[key] = value
		}
	case "/mdm/v2/assets/associate":
		body["eventId"] = "fixture-licence-event"
	case "/mdm/v2/assets/disassociate":
		p.released++
		body["eventId"] = "fixture-release-event"
	case "/mdm/v2/status":
		body["eventStatus"], body["eventType"], body["numCompleted"], body["numRequested"] = "COMPLETE", "ASSOCIATE", 1, 1
	default:
		p.t.Errorf("unexpected Apps and Books path %s", request.URL.Path)
	}
	body["mdmInfo"] = p.claim
	raw, err := json.Marshal(body)
	if err != nil {
		p.t.Error(err)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
}

// An optional store app offered to an iPad that may already hold its own copy,
// then withdrawn after installation: the assignment is made and read on the
// mounted console routes, the library is reconciled as the server does it, and
// the device uses the signed check-in route. Apple's app.managed guidance says
// an Optional configuration does not itself manage a present app, and that
// removing the configuration removes a managed one.
func TestMDMReleaseOptionalStoreAppTakeoverAndWithdrawal(t *testing.T) {
	t.Parallel()
	const (
		bundle        = "com.example.optionalapp"
		kind          = "com.apple.configuration.app.managed"
		advertisement = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `","com.apple.configuration.management.status-subscriptions"]},"status-items":["app.managed.list"]}}}},"Errors":[]}`
		catalogue     = "/api/v1/mdm/apps-catalogue"
	)
	ctx := t.Context()
	f := newManagementFixture(t)
	pool := f.harness.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.harness.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := f.harness.MigrationPool().QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := mdmdb.New(pool).RecordMDMDeviceInformationTarget(ctx, mdmdb.RecordMDMDeviceInformationTargetParams{
		DeviceChannelID: f.channel.DeviceChannelID,
		Platform:        pgtype.Text{String: "ios", Valid: true},
		ModelFamily:     pgtype.Text{String: "iPad", Valid: true},
		OperatingSystem: pgtype.Text{String: "iOS", Valid: true},
		OsVersion:       pgtype.Text{String: "27.3", Valid: true},
		ModelIdentifier: pgtype.Text{String: "iPad14,1", Valid: true},
		UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE mdm_devices SET serial_number='fixture-optional-serial' WHERE device_channel_id=$1`, f.channel.DeviceChannelID)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191) ON CONFLICT DO NOTHING`, f.identity.enrolment)
	group := groupOverlapGroup(t, f.harness, f.identity.session, "Optional app fixture")
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, f.identity.enrolment)
	// The content lookup is a separate Apple service; its answer is seeded.
	exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES('321654',$1,clock_timestamp())`, bundle)

	var instance uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x61}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile("../../../mdm/appsbooks/testdata/service-config.json")
	if err != nil {
		t.Fatal(err)
	}
	config = bytes.Replace(config, []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","clientConfig":`), 1)
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	provider := &optionalAppsProvider{t: t, config: config, expiry: expiry, library: "fixture-optional-library"}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	setup, err := appsbooks.NewOwnerSetup(appsbooks.CustodyConfig{Enabled: true, Pool: pool, InstanceID: instance, Envelope: envelope}, provider, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	service, err := appsbooks.NewCatalogueService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountAppsCatalogueRoutes(router, httpapi.AppsCatalogueRoutesConfig{
		Sessions: auth.NewStore(pool), Service: service, Assignments: service, Registration: setup, ExpectedOrigin: ownerEnrollmentTestOrigin, Limits: limits,
	}); err != nil {
		t.Fatal(err)
	}
	console := func(method, target, body string, want int) []byte {
		t.Helper()
		request := mountedSyncRequest(f.identity).WithContext(ctx)
		request.Method = method
		parsed := httptest.NewRequest(method, target, nil)
		request.URL, request.RequestURI = parsed.URL, parsed.RequestURI
		request.Header.Del("Idempotency-Key")
		if body == "" {
			request.Body, request.ContentLength = http.NoBody, 0
			request.Header.Del("Content-Type")
			request.Header.Del("Origin")
		} else {
			request.Body, request.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		}
		out := httptest.NewRecorder()
		router.ServeHTTP(out, request)
		if out.Code != want {
			t.Fatalf("%s %s = HTTP %d %s, want %d", method, target, out.Code, out.Body, want)
		}
		return out.Body.Bytes()
	}
	token := base64.StdEncoding.EncodeToString([]byte(`{"token":"optional-fixture-private","expDate":"` + expiry.Add(time.Hour).Format(time.RFC3339) + `"}`))
	console(http.MethodPost, catalogue+"/locations", `{"expectedLibraryUid":"`+provider.library+`","contentToken":"`+token+`","confirmExclusiveLocation":true,"recoverIncomplete":false}`, http.StatusOK)
	var unit uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT unit_id FROM mdm_apps_books_custody_heads`).Scan(&unit); err != nil {
		t.Fatal(err)
	}

	phone := newSignedDDMFixtureDevice(t, f)
	status := func(report string) {
		t.Helper()
		if out := phone.send(t, phone.channel, "status", []byte(report)); out.Code != http.StatusOK {
			t.Fatalf("signed status = HTTP %d, want 200", out.Code)
		}
	}
	status(advertisement)

	assign := func(rest string) {
		t.Helper()
		console(http.MethodPut, catalogue+"/assignments", `{"unitId":"`+unit.String()+`","adamId":"321654","pricingParam":"STDQ",`+rest+`}`, http.StatusNoContent)
	}
	reconcile := func() {
		t.Helper()
		// Stand in for the passing of the licence poll interval.
		exec(`UPDATE mdm_apps_books_licence_targets SET next_at=clock_timestamp()`)
		if err := setup.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	assign(`"groupIds":["` + group + `"],"installMode":"optional","allocateDeviceLicences":true`)
	const declared = `SELECT count(*) FROM mdm_apps_books_installs WHERE declaration_id IS NOT NULL AND retired_at IS NULL`
	for range 5 {
		reconcile()
		if count(declared) == 1 {
			break
		}
	}
	if count(declared) != 1 {
		t.Fatal("the optional offer was not published after its licence completed")
	}
	var install uuid.UUID
	if err := f.harness.MigrationPool().QueryRow(ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, f.identity.enrolment).Scan(&install); err != nil {
		t.Fatal(err)
	}
	identifier := declarative.ManagedAppPrefix + install.String()

	served := func() (configuration, activation bool) {
		t.Helper()
		out := phone.checkIn(t, "declaration-items")
		var manifest declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &manifest) != nil {
			t.Fatalf("signed declaration-items = HTTP %d", out.Code)
		}
		named := func(want string) func(declarative.Item) bool {
			return func(item declarative.Item) bool { return item.Identifier == want }
		}
		return slices.ContainsFunc(manifest.Declarations.Configurations, named(identifier)),
			slices.ContainsFunc(manifest.Declarations.Activations, named(identifier+".activation"))
	}
	if configuration, activation := served(); !configuration || !activation {
		t.Fatalf("the device was not served the optional pair: configuration=%t activation=%t", configuration, activation)
	}
	out := phone.checkIn(t, "declaration/configuration/"+identifier)
	var item struct {
		Type    string
		Payload struct {
			AppStoreID      string
			InstallBehavior struct {
				Install string
				License struct{ Assignment string }
			}
		}
	}
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &item) != nil || item.Type != kind || item.Payload.AppStoreID != "321654" ||
		item.Payload.InstallBehavior.Install != "Optional" || item.Payload.InstallBehavior.License.Assignment != "Device" {
		t.Fatalf("served app declaration = HTTP %d %s", out.Code, out.Body)
	}

	type installRead struct {
		BundleIdentifier *string `json:"bundleIdentifier"`
		InstallMode      string  `json:"installMode"`
		State            string  `json:"state"`
		Reason           *string `json:"reason"`
		ReportedVersion  string  `json:"reportedVersion"`
	}
	installs := func() []installRead {
		t.Helper()
		var read struct {
			Installs []installRead `json:"installs"`
		}
		if err := json.Unmarshal(console(http.MethodGet, catalogue+"/installs?enrolmentId="+f.identity.enrolment.String(), "", http.StatusOK), &read); err != nil {
			t.Fatal(err)
		}
		return read.Installs
	}
	report := func(state, update, version, wantState, wantReason string) {
		t.Helper()
		app := map[string]string{"identifier": bundle, "declaration-identifier": identifier, "state": state}
		if update != "" {
			app["update-state"] = update
		}
		if version != "" {
			app["short-version"] = version
		}
		entry, err := json.Marshal(app)
		if err != nil {
			t.Fatal(err)
		}
		status(`{"StatusItems":{"app":{"managed":{"list":[` + string(entry) + `]}}},"Errors":[],"FullReport":false}`)
		got := installs()
		if len(got) != 1 || got[0].InstallMode != "Optional" || got[0].State != wantState || got[0].BundleIdentifier == nil || *got[0].BundleIdentifier != bundle ||
			got[0].ReportedVersion != version || (wantReason == "") != (got[0].Reason == nil) || got[0].Reason != nil && *got[0].Reason != wantReason {
			t.Fatalf("install read after %s = %+v", entry, got)
		}
	}
	const ownership = `SELECT count(*) FROM mdm_app_management_ownership WHERE enrolment_id=$1`
	const appCommands = `SELECT count(*) FROM mdm_commands WHERE request_type IN ('InstallApplication','RemoveApplication')`
	// Takeover: a present app stays the user's until they hand it over, and
	// only the device's managed report makes the server own it.
	report("optional", "", "", "declaration-reported", "optional")
	report("prompting-for-management", "", "", "declaration-reported", "prompting-for-management")
	reconcile()
	if count(ownership, f.identity.enrolment) != 0 || count(appCommands) != 0 {
		t.Fatal("an offer awaiting the user's consent was treated as managed or sent by command")
	}
	report("downloading", "", "", "declaration-reported", "downloading")
	report("managed", "", "1.0", "installed", "")
	reconcile()
	if count(ownership, f.identity.enrolment) != 1 || count(appCommands) != 0 || count(declared) != 1 {
		t.Fatal("the managed report did not take the app over under the same declaration")
	}
	// A requested update keeps the old installation visible until the
	// device reports the new version and clears the separate update state.
	report("managed", "available", "1.0", "installed", "available")
	report("managed", "updating", "1.0", "installed", "updating")
	report("managed", "", "2.0", "installed", "")

	// Withdrawal of the installed app: the pair leaves the device's set, which
	// is what removes the app, and then the licence the assignment took is
	// given back.
	if provider.released != 0 {
		t.Fatal("the licence was released while the app was still offered")
	}
	assign(`"groupIds":[]`)
	reconcile()
	if configuration, activation := served(); configuration || activation {
		t.Fatalf("the withdrawn pair is still served: configuration=%t activation=%t", configuration, activation)
	}
	if out := phone.checkIn(t, "declaration/configuration/"+identifier); out.Code == http.StatusOK {
		t.Fatal("the withdrawn configuration can still be fetched")
	}
	if got := installs(); len(got) != 0 {
		t.Fatalf("the device still lists the withdrawn install: %+v", got)
	}
	if count(appCommands) != 0 || provider.released != 1 {
		t.Fatalf("withdrawal sent an app command or did not release the licence once: %d", provider.released)
	}
}

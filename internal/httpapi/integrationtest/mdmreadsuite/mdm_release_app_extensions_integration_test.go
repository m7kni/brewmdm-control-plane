package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

// Adapt Apple's app.managed example 4 and app.managed.list schema at 4247d8083.
// The app and extension have separate plists, and only the extension's asset
// changes. All check-ins are synthetic; no manifest URL or DataURL is followed.
func TestMDMReleaseManagedAppExtensionMountedDelivery(t *testing.T) {
	t.Parallel()
	const (
		kind              = "com.apple.configuration.app.managed"
		assetKind         = "com.apple.asset.data"
		statusItem        = "app.managed.list"
		subscriptionType  = "com.apple.configuration.management.status-subscriptions"
		appBundle         = "com.example.fixtureapp"
		extensionBundle   = appBundle + ".extension"
		identifier        = "com.example.managed-extension-fixture"
		appAsset          = identifier + ".app-data"
		extensionAsset    = identifier + ".extension-data"
		activation        = identifier + ".activation"
		assetOrigin       = "https://assets.example.test"
		assetBase         = assetOrigin + "/mdm/v1/assets/"
		media             = "application/plist"
		appPayload        = `{"ManifestURL":"https://downloads.example.test/fixture.plist","InstallBehavior":{"Install":"Optional"},"AppConfig":{"DataAssetReference":"` + appAsset + `"},"ExtensionConfigs":{"` + extensionBundle + ` (ABCDE12345)":{"DataAssetReference":"` + extensionAsset + `"}}}`
		activationPayload = `{"StandardConfigurations":["` + identifier + `"]}`
		advertisement     = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `","` + subscriptionType + `"],"assets":["` + assetKind + `"]},"status-items":["` + statusItem + `"]}}}},"Errors":[]}`
	)
	f := newManagementFixture(t) // The fixture device channel is supervised, not User Enrollment.
	pool := f.harness.ApplicationPool()
	if err := mdmdb.New(pool).RecordMDMDeviceInformationTarget(t.Context(), mdmdb.RecordMDMDeviceInformationTargetParams{
		DeviceChannelID: f.channel.DeviceChannelID,
		Platform:        pgtype.Text{String: "ios", Valid: true},
		ModelFamily:     pgtype.Text{String: "iPhone", Valid: true},
		OperatingSystem: pgtype.Text{String: "iOS", Valid: true},
		OsVersion:       pgtype.Text{String: "27.3", Valid: true},
		ModelIdentifier: pgtype.Text{String: "iPhone16,2", Valid: true},
		UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	f.engine = declarative.NewPostgresEngine(pool, true, assetOrigin).WithStatusSubscriptionsEnabled(true)
	service := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), true, assetOrigin).WithStatusSubscriptionsEnabled(true)
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeclarationRoutes(router, httpapi.MDMDeclarationRoutesConfig{
		Sessions: auth.NewStore(pool), Authority: service, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	reader, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{
		Sessions: auth.NewStore(pool), Service: reader, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	phone := newSignedDDMFixtureDevice(t, f)
	status := func(report string) {
		t.Helper()
		if out := phone.send(t, phone.channel, "status", []byte(report)); out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	manifest := func() declarative.Manifest {
		t.Helper()
		out := phone.checkIn(t, "declaration-items")
		var got declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &got) != nil || got.DeclarationsToken == "" {
			t.Fatalf("signed declaration-items = HTTP %d, want a versioned manifest", out.Code)
		}
		return got
	}
	requireJSON := func(got json.RawMessage, want string) {
		t.Helper()
		var actual, expected any
		if json.Unmarshal(got, &actual) != nil || json.Unmarshal([]byte(want), &expected) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("JSON = %s, want %s", got, want)
		}
	}
	fetch := func(items []declarative.Item, class, name, typ string) servedDeclaration {
		t.Helper()
		out := phone.checkIn(t, "declaration/"+class+"/"+name)
		var item servedDeclaration
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &item) != nil || item.Type != typ || item.Identifier != name ||
			item.ServerToken == "" || !slices.Contains(items, declarative.Item{Identifier: name, ServerToken: item.ServerToken}) {
			t.Fatalf("signed fetch of %s = HTTP %d, want the exact manifest item", name, out.Code)
		}
		return item
	}
	saveAsset := func(id, name, label, key string) (uuid.UUID, []byte) {
		t.Helper()
		data, err := plist.Marshal(map[string]string{"Label": label})
		if err != nil {
			t.Fatal(err)
		}
		input := map[string]any{
			"class": "asset", "type": assetKind, "identifier": name, "payload": base64.StdEncoding.EncodeToString([]byte(`{}`)),
			"enrolmentIds": []string{f.identity.enrolment.String()},
			"asset":        map[string]string{"contentType": media, "contentBase64": base64.StdEncoding.EncodeToString(data)},
		}
		if id != "" {
			input["declarationId"], input["enrolmentIds"] = id, []string{}
		}
		wire, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request := mountedSyncRequest(f.identity).WithContext(t.Context())
		request.URL.Path = "/api/v1/mdm/declarations"
		request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(wire)), int64(len(wire))
		request.Header.Set("Idempotency-Key", "managed-extension-fixture-"+key)
		out := httptest.NewRecorder()
		router.ServeHTTP(out, request)
		var receipt struct {
			DeclarationID uuid.UUID `json:"declarationId"`
		}
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &receipt) != nil || receipt.DeclarationID == uuid.Nil {
			t.Fatalf("Owner save of %s = HTTP %d, want an assigned asset receipt", name, out.Code)
		}
		return receipt.DeclarationID, data
	}
	readAsset := func(m declarative.Manifest, name string, data []byte) (declarative.Item, string) {
		t.Helper()
		item := fetch(m.Declarations.Assets, "asset", name, assetKind)
		var payload struct {
			Authentication struct{ Type string }
			Reference      struct {
				DataURL, ContentType string
				Size                 int
				Hash                 string `json:"Hash-SHA-256"`
			}
		}
		digest := sha256.Sum256(data)
		if json.Unmarshal(item.Payload, &payload) != nil || payload.Authentication.Type != "MDM" || payload.Reference.ContentType != media ||
			payload.Reference.Size != len(data) || payload.Reference.Hash != hex.EncodeToString(digest[:]) {
			t.Fatalf("%s did not reference the exact authored plist with MDM authentication", name)
		}
		return declarative.Item{Identifier: name, ServerToken: item.ServerToken}, payload.Reference.DataURL
	}

	status(advertisement)
	before := manifest()
	subscription := "com.brewmdm.status-subscriptions." + f.identity.enrolment.String()
	requireJSON(fetch(before.Declarations.Configurations, "configuration", subscription, subscriptionType).Payload, `{"StatusItems":[{"Name":"`+statusItem+`"}]}`)
	appID, appData := saveAsset("", appAsset, "Containing app", "app")
	extensionID, extensionData := saveAsset("", extensionAsset, "Extension", "extension")
	f.mustSave("", "configuration", kind, identifier, appPayload, "app-extension-save")
	f.mustSave("", "activation", activationType, activation, activationPayload, "app-extension-activate")
	first := manifest()
	if first.DeclarationsToken == before.DeclarationsToken {
		t.Fatal("authoring the app and its extension did not change the manifest")
	}
	app := fetch(first.Declarations.Configurations, "configuration", identifier, kind)
	requireJSON(app.Payload, appPayload)
	requireJSON(fetch(first.Declarations.Activations, "activation", activation, activationType).Payload, activationPayload)
	appItem, appURL := readAsset(first, appAsset, appData)
	extensionItem, extensionURL := readAsset(first, extensionAsset, extensionData)
	if appURL != assetBase+appID.String() || extensionURL != assetBase+extensionID.String() || appURL == extensionURL {
		t.Fatal("app and extension did not receive separate hosted locators")
	}

	id, revisedData := saveAsset(extensionID.String(), extensionAsset, "Revised extension", "extension-revise")
	next := manifest()
	revised, revisedURL := readAsset(next, extensionAsset, revisedData)
	if id != extensionID || revisedURL == extensionURL || revised.ServerToken == extensionItem.ServerToken || next.DeclarationsToken == first.DeclarationsToken ||
		slices.Contains(next.Declarations.Assets, extensionItem) || !slices.Equal(next.Declarations.Configurations, first.Declarations.Configurations) ||
		!slices.Equal(next.Declarations.Activations, first.Declarations.Activations) {
		t.Fatal("extension asset replacement did not change only its item and manifest token")
	}
	locator, hosted := strings.CutPrefix(revisedURL, assetBase)
	if _, err := uuid.Parse(locator); !hosted || err != nil {
		t.Fatal("replacement extension asset lacks a hosted revision locator")
	}
	if item, url := readAsset(next, appAsset, appData); item != appItem || url != appURL {
		t.Fatal("extension asset replacement changed the containing app's asset")
	}
	requireJSON(fetch(next.Declarations.Configurations, "configuration", identifier, kind).Payload, appPayload)

	appFacts := func() []deviceread.MDMDeclarativeFact {
		t.Helper()
		request := mountedSyncRequest(f.identity).WithContext(t.Context())
		request.Method, request.URL.Path = http.MethodGet, "/api/v1/mdm/enrolments/"+f.identity.enrolment.String()
		request.Body, request.ContentLength = http.NoBody, 0
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		out := httptest.NewRecorder()
		router.ServeHTTP(out, request)
		var detail deviceread.EnrolmentDetail
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &detail) != nil || detail.Enrolment.EnrolmentID != f.identity.enrolment.String() {
			t.Fatalf("Owner enrolment detail = HTTP %d, want the assigned iPhone", out.Code)
		}
		return slices.DeleteFunc(detail.StatusFacts, func(fact deviceread.MDMDeclarativeFact) bool { return fact.Source != statusItem })
	}
	if facts := appFacts(); len(facts) != 0 {
		t.Fatal("serving the declaration and assets alone appeared as a device report")
	}
	// Apple's report uses the extension's bundle ID, not the composed ID in
	// ExtensionConfigs. It can distinguish an unread extension from a valid app config.
	const reported = `{"identifier":"` + appBundle + `","declaration-identifier":"` + identifier + `","config-state":{"app-config-state":{"state":"valid"},"extension-config-state":{"` + extensionBundle + `":{"state":"unknown"}}}}`
	status(`{"StatusItems":{"app":{"managed":{"list":[` + reported + `]}}},"Errors":[],"FullReport":false}`)
	facts := appFacts()
	if len(facts) != 1 || facts[0].Path != statusItem+"["+appBundle+"]" || facts[0].ObservedAt.IsZero() {
		t.Fatalf("Owner enrolment detail did not show the reported containing app: %+v", facts)
	}
	requireJSON(facts[0].Value, reported)
}

package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// managementFixture drives the mounted declaration routes as the console does,
// and the device's own endpoints as a device does.
type managementFixture struct {
	t        *testing.T
	harness  *testdb.Harness
	identity mountedSyncIdentity
	engine   *declarative.PostgresEngine
	router   http.Handler
	channel  mdm.EnrolmentChannel
	signer   []byte
}

func newManagementFixture(t *testing.T) *managementFixture {
	t.Helper()
	harness := startMDMDeclarationSyncHarness(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	f := &managementFixture{t: t, harness: harness, identity: seedDeclarationsReader(ctx, t, harness, 0, "owner")}
	// The device engine and operator service options of cmd/brewmdmd (predicates
	// and status subscriptions on), without an asset origin: no asset is saved.
	f.engine = declarative.NewPostgresEngine(pool, true).WithStatusSubscriptionsEnabled(true)
	service := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), true).WithStatusSubscriptionsEnabled(true)
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeclarationRoutes(router, httpapi.MDMDeclarationRoutesConfig{
		Sessions: auth.NewStore(pool), Authority: service, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMDeclarationsReadRoutes(router, httpapi.MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	var channel string
	if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, f.identity.enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	f.channel = mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if f.signer, err = x509.CreateCertificate(rand.Reader, certificate, certificate, public, private); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(f.signer)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Enable(ctx, f.identity.enrolment, f.identity.session.UserID); err != nil {
		t.Fatal(err)
	}
	// Constructed from apple/device-management, declarative/status/
	// management.client-capabilities.yaml; not device-recorded evidence.
	f.status(`{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.passcode.settings"],"management":["com.apple.management.organization-info","com.apple.management.properties","com.apple.management.server-capabilities"]},"status-items":["device.model.family","device.operating-system.version"]}}}},"Errors":[]}`)
	return f
}

func (f *managementFixture) device(endpoint string, data []byte) []byte {
	f.t.Helper()
	response, err := f.engine.Serve(context.Background(), declarative.Request{SignerCertificateDER: f.signer, EnrolmentID: f.identity.enrolment, Channel: f.channel, Endpoint: endpoint, Data: data})
	if err != nil {
		f.t.Fatalf("device %s: %v", endpoint, err)
	}
	return response.Body
}

func (f *managementFixture) status(report string) { f.t.Helper(); f.device("status", []byte(report)) }

func (f *managementFixture) save(id, class, kind, identifier, payload, key string) (int, string) {
	f.t.Helper()
	input := map[string]any{"class": class, "type": kind, "identifier": identifier, "payload": base64.StdEncoding.EncodeToString([]byte(payload)), "enrolmentIds": []string{f.identity.enrolment.String()}}
	if id != "" {
		input["declarationId"], input["enrolmentIds"] = id, []string{}
	}
	body, err := json.Marshal(input)
	if err != nil {
		f.t.Fatal(err)
	}
	request := mountedSyncRequest(f.identity)
	request.URL.Path = "/api/v1/mdm/declarations"
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.Header.Set("Idempotency-Key", "management-declarations-"+key)
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &receipt)
	return response.Code, receipt.DeclarationID
}

func (f *managementFixture) mustSave(id, class, kind, identifier, payload, key string) string {
	f.t.Helper()
	status, saved := f.save(id, class, kind, identifier, payload, key)
	if status != http.StatusOK || saved == "" {
		f.t.Fatalf("save %s %s = %d", kind, payload, status)
	}
	return saved
}

type servedDeclaration struct {
	Type, Identifier, ServerToken string
	Payload                       json.RawMessage
}

func (f *managementFixture) fetch(class, identifier string) servedDeclaration {
	f.t.Helper()
	var served servedDeclaration
	if err := json.Unmarshal(f.device("declaration/"+class+"/"+identifier, nil), &served); err != nil {
		f.t.Fatal(err)
	}
	return served
}

// requireServed compares JSON values with numbers kept as written.
func (f *managementFixture) requireServed(class, identifier, kind, payload string) servedDeclaration {
	f.t.Helper()
	served := f.fetch(class, identifier)
	var got, want any
	for _, document := range []struct {
		raw   string
		value *any
	}{{string(served.Payload), &got}, {payload, &want}} {
		decoder := json.NewDecoder(strings.NewReader(document.raw))
		decoder.UseNumber()
		if err := decoder.Decode(document.value); err != nil {
			f.t.Fatal(err)
		}
	}
	if served.Type != kind || served.Identifier != identifier || !reflect.DeepEqual(got, want) {
		f.t.Fatalf("served %+v payload %s, want %s", served, served.Payload, payload)
	}
	return served
}

func (f *managementFixture) read() map[string]httpapi.MDMDeclarationRead {
	f.t.Helper()
	request := mountedSyncRequest(f.identity)
	request.Method, request.URL.Path = http.MethodGet, "/api/v1/mdm/declarations"
	request.Body, request.ContentLength = http.NoBody, 0
	request.Header.Del("Content-Type")
	request.Header.Del("Idempotency-Key")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	var result httpapi.MDMDeclarationsRead
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil {
		f.t.Fatalf("declarations read = %d %s", response.Code, response.Body)
	}
	items := map[string]httpapi.MDMDeclarationRead{}
	for _, item := range result.Items {
		items[item.Identifier] = item
	}
	return items
}

const (
	propertiesType   = "com.apple.management.properties"
	organisationType = "com.apple.management.organization-info"
	activationType   = "com.apple.activation.simple"
	configType       = "com.apple.configuration.passcode.settings"
	// Apple's own example of the declaration, at the pinned revision.
	appleProperties = `{"is-part-time":false,"groups":["teacher","grade 1","grade 2","it-admin"]}`
)

func TestMDMManagementPropertiesRoundTripThroughTheMountedRoute(t *testing.T) {
	t.Parallel()
	f := newManagementFixture(t)
	id := f.mustSave("", "management", propertiesType, "com.example.properties", appleProperties, "apple-example")
	first := f.requireServed("management", "com.example.properties", propertiesType, appleProperties)
	if items := f.device("declaration-items", nil); !bytes.Contains(items, []byte(first.ServerToken)) {
		t.Fatalf("manifest omits the properties: %s", items)
	}
	const everyValue = `{"string":"","unicode":"Zoë \"quoted\"","true":true,"null":null,"integer":9007199254740993,"negative":-1,"real":0.25,"large":1000000000000000000000000000000,"array":[],"mixed":["a",1,false,null,{"b":[2]}],"object":{},"nested":{"level":{"two":["x"]}},"dotted.name":"d","ANY":"literal","with space":1}`
	f.mustSave(id, "management", propertiesType, "com.example.properties", everyValue, "every-value")
	second := f.requireServed("management", "com.example.properties", propertiesType, everyValue)
	if second.ServerToken == first.ServerToken {
		t.Fatal("a revision kept the server token")
	}
	// Names another declaration type gives a meaning are the administrator's here.
	const ownNames = `{"Predicate":true,"StandardConfigurations":"com.brewmdm.profile.example","Reference":{"DataURL":1},"Version":null}`
	f.mustSave(id, "management", propertiesType, "com.example.properties", ownNames, "own-names")
	f.requireServed("management", "com.example.properties", propertiesType, ownNames)
	f.mustSave("", "management", propertiesType, "com.example.empty-properties", `{}`, "empty")
	f.requireServed("management", "com.example.empty-properties", propertiesType, `{}`)

	for key, refused := range map[string]struct{ class, kind, payload string }{
		"empty-name":           {"management", propertiesType, `{"":true}`},
		"not-an-object":        {"management", propertiesType, `["groups"]`},
		"organisation-unknown": {"management", organisationType, `{"Name":"Example","groups":["teacher"]}`},
		"organisation-any":     {"management", organisationType, `{"Name":"Example","ANY":true}`},
		"activation-unknown":   {"activation", activationType, `{"StandardConfigurations":[],"groups":["teacher"]}`},
		"passcode-unknown":     {"configuration", configType, `{"MinimumLength":8,"groups":["teacher"]}`},
		"server-capabilities":  {"management", "com.apple.management.server-capabilities", `{"Version":"1.0.0","SupportedFeatures":{}}`},
	} {
		if status, _ := f.save("", refused.class, refused.kind, "com.example.refused", refused.payload, key); status != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", key, status)
		}
	}
	if _, found := f.read()["com.example.refused"]; found {
		t.Fatal("a refused declaration was stored")
	}
}

func TestMDMOrganisationInformationRejectsKeysOutsideItsObjectShape(t *testing.T) {
	t.Parallel()
	f := newManagementFixture(t)
	const identifier = "com.example.organisation"
	const valid = `{"Name":"Example","URL":"https://support.example.test","Proof":{}}`
	id := f.mustSave("", "management", organisationType, identifier, valid, "organisation-shape")
	before := f.requireServed("management", identifier, organisationType, valid)
	for _, tc := range []struct{ name, payload string }{
		{"flattened-proof-key", `{"Name":"Example","Proof.IdentityToken":true}`},
		{"unknown-nested-key", `{"Name":"Example","Proof":{"Name":"Example"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if status, _ := f.save(id, "management", organisationType, identifier, tc.payload, tc.name); status != http.StatusBadRequest {
				t.Errorf("invalid organisation update = %d, want 400", status)
			}
		})
	}
	if after := f.requireServed("management", identifier, organisationType, valid); after.ServerToken != before.ServerToken {
		t.Fatal("refused organisation updates changed the served revision")
	}
	// The same spellings are ordinary data in the Properties wildcard.
	const properties = `{"Proof.IdentityToken":true,"Proof":{"Name":"Example"}}`
	f.mustSave("", "management", propertiesType, "com.example.wildcard", properties, "organisation-wildcard-control")
	f.requireServed("management", "com.example.wildcard", propertiesType, properties)
}

// Contact values follow management/organization-info/example1.json at the
// Apple release pin (9e7fdbe23990). The declaration status is synthetic.
func TestMDMOrganisationInformationReopensAndRevisesStandalone(t *testing.T) {
	t.Parallel()
	f := newManagementFixture(t)
	const (
		identifier = "com.example.organisation-contact"
		before     = `{"Name":"Example, Inc.","Email":"admin@example.com","URL":"https://site.example.com/support"}`
		after      = `{"Name":"Example, Inc.","Email":"help@example.test","URL":"https://site.example.com/support"}`
	)
	id := f.mustSave("", "management", organisationType, identifier, before, "organisation-contact-save")
	open := func(id string) *httptest.ResponseRecorder {
		t.Helper()
		request := mountedSyncRequest(f.identity)
		request.Method, request.URL.Path = http.MethodGet, "/api/v1/mdm/declarations/"+id+"/document"
		request.Body, request.ContentLength = http.NoBody, 0
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		return response
	}
	requireCurrent := func(want string) declarative.ProductivityDocument {
		t.Helper()
		response := open(id)
		var document declarative.ProductivityDocument
		var gotPayload, wantPayload map[string]string
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(response.Body.Bytes(), &document) != nil || json.Unmarshal(document.Payload, &gotPayload) != nil ||
			json.Unmarshal([]byte(want), &wantPayload) != nil || !reflect.DeepEqual(gotPayload, wantPayload) ||
			document.DeclarationID != id || document.Identifier != identifier || document.Type != organisationType || document.RevisionID == "" {
			t.Fatalf("open organisation document = %d %s, want current contact %s", response.Code, response.Body, want)
		}
		return document
	}
	requireManifest := func(token string) declarative.Manifest {
		t.Helper()
		var manifest declarative.Manifest
		if err := json.Unmarshal(f.device("declaration-items", nil), &manifest); err != nil {
			t.Fatal(err)
		}
		item := declarative.Item{Identifier: identifier, ServerToken: token}
		if token == "" || manifest.DeclarationsToken == "" || len(manifest.Declarations.Activations) != 0 || !slices.Contains(manifest.Declarations.Management, item) {
			t.Fatalf("manifest does not list the contact as standalone management: %+v", manifest)
		}
		return manifest
	}
	first := requireCurrent(before)
	firstServed := f.requireServed("management", identifier, organisationType, before)
	firstManifest := requireManifest(firstServed.ServerToken)

	// The Owner edits the current document without resending the assignment.
	if revisedID := f.mustSave(first.DeclarationID, "management", organisationType, first.Identifier, after, "organisation-contact-revise"); revisedID != id {
		t.Fatalf("save created %s instead of revising %s", revisedID, id)
	}
	second := requireCurrent(after)
	secondServed := f.requireServed("management", identifier, organisationType, after)
	secondManifest := requireManifest(secondServed.ServerToken)
	if second.RevisionID == first.RevisionID || secondServed.ServerToken == firstServed.ServerToken || secondManifest.DeclarationsToken == firstManifest.DeclarationsToken {
		t.Fatal("organisation contact change did not produce a new revision and manifest token")
	}

	f.status(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[],"assets":[],"management":[{"identifier":"` + identifier + `","server-token":"` + secondServed.ServerToken + `","active":false,"valid":"valid"}]}}},"Errors":[],"FullReport":false}`)
	item := f.read()[identifier]
	if len(item.Assignments) != 1 || item.Assignments[0].EnrolmentID != f.identity.enrolment.String() || item.Assignments[0].Ownership != "direct" {
		t.Fatalf("contact lost its original direct enrolment: %+v", item.Assignments)
	}
	reported := item.Assignments[0].Reported
	if reported == nil || reported.State != "matched" || reported.RevisionID == nil || *reported.RevisionID != second.RevisionID ||
		reported.Active == nil || *reported.Active || reported.Valid == nil || *reported.Valid != "valid" {
		t.Fatalf("standalone contact report not matched to the new revision: %+v", reported)
	}

	// An otherwise valid declaration with a proof token is delivered to its
	// target, but the unmasked Owner editor must not return any of it.
	const withProof = `{"Name":"Example, Inc.","Proof":{"IdentityToken":"synthetic-proof-value"}}`
	proofID := f.mustSave("", "management", organisationType, "com.example.organisation-with-proof", withProof, "organisation-with-proof")
	f.requireServed("management", "com.example.organisation-with-proof", organisationType, withProof)
	refused := open(proofID)
	var failure map[string]json.RawMessage
	if refused.Code != http.StatusNotFound || json.Unmarshal(refused.Body.Bytes(), &failure) != nil || string(failure["error"]) != `"not_found"` ||
		failure["payload"] != nil || bytes.Contains(refused.Body.Bytes(), []byte("synthetic-proof-value")) {
		t.Fatalf("proof-bearing document was not refused whole: %d", refused.Code)
	}
}

// Constructed from account.ldap.yaml and account.list.ldap.yaml and their
// examples at Apple's 27.3 release pin (4247d8083a5d). The reports and
// declaration are synthetic; no LDAP server or device is contacted.
func TestMDMReleaseLDAPAuthoringDeliveryAndWithdrawal(t *testing.T) {
	t.Parallel()
	const (
		kind              = "com.apple.configuration.account.ldap"
		identifier        = "com.example.release-ldap"
		payload           = `{"VisibleName":"Work Directory","HostName":"ldap.example.test","SearchSettings":[{"VisibleDescription":"Search Work","SearchBase":"dc=example,dc=test","Scope":"Subtree"}]}`
		activation        = identifier + ".activation"
		activationPayload = `{"StandardConfigurations":["` + identifier + `"]}`
		subscriptionType  = "com.apple.configuration.management.status-subscriptions"
		ldapStatus        = "account.list.ldap"
		managedAccount    = "ldap-managed-fixture"
		otherAccount      = "ldap-other-fixture"
		capability        = `"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `","` + subscriptionType + `"]},"status-items":["` + ldapStatus + `"]}}`
	)
	f := newManagementFixture(t)
	ctx := t.Context()
	// LDAP is system-scoped on iOS but user-scoped on macOS. Set the
	// existing synthetic device channel's target through its normal store
	// writer and advertise LDAP through actual status ingestion.
	if err := mdmdb.New(f.harness.ApplicationPool()).RecordMDMDeviceInformationTarget(ctx, mdmdb.RecordMDMDeviceInformationTargetParams{
		DeviceChannelID: f.channel.DeviceChannelID,
		Platform:        pgtype.Text{String: "ios", Valid: true},
		ModelFamily:     pgtype.Text{String: "iPhone", Valid: true},
		OperatingSystem: pgtype.Text{String: "iOS", Valid: true},
		OsVersion:       pgtype.Text{String: "27.2", Valid: true},
		ModelIdentifier: pgtype.Text{String: "iPhone16,2", Valid: true},
		UpdatedAt:       pgtype.Timestamptz{Time: time.Now(), Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	device := newSignedDDMFixtureDevice(t, f)
	sendStatus := func(report string) {
		t.Helper()
		if out := device.send(t, device.channel, "status", []byte(report)); out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed LDAP status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	readManifest := func() declarative.Manifest {
		t.Helper()
		out := device.checkIn(t, "declaration-items")
		var manifest declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &manifest) != nil || manifest.DeclarationsToken == "" {
			t.Fatalf("signed declaration-items = HTTP %d, want a versioned manifest", out.Code)
		}
		return manifest
	}
	fetch := func(items []declarative.Item, class, name, typ, expected string) {
		t.Helper()
		out := device.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		var got, want any
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Type != typ || served.Identifier != name ||
			served.ServerToken == "" || !slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) ||
			json.Unmarshal(served.Payload, &got) != nil || json.Unmarshal([]byte(expected), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("signed fetch of %s = HTTP %d, want its manifest item and expected payload", name, out.Code)
		}
	}
	sendStatus(`{"StatusItems":{"management":{` + capability + `}},"Errors":[]}`)
	before := readManifest()
	subscription := "com.brewmdm.status-subscriptions." + f.identity.enrolment.String()
	fetch(before.Declarations.Configurations, "configuration", subscription, subscriptionType, `{"StatusItems":[{"Name":"`+ldapStatus+`"}]}`)
	fetch(before.Declarations.Activations, "activation", subscription+".activation", activationType, `{"StandardConfigurations":["`+subscription+`"]}`)

	// The published example uses VisibleName inside SearchSettings. Only the
	// nested key changes between this control and the accepted request.
	invalid := strings.Replace(payload, `"VisibleDescription"`, `"VisibleName"`, 1)
	if status, _ := f.save("", "configuration", kind, identifier, invalid, "ldap-invalid-shape"); status != http.StatusBadRequest {
		t.Fatalf("nested VisibleName save = %d, want 400", status)
	}
	if _, found := f.read()[identifier]; found || !reflect.DeepEqual(readManifest(), before) {
		t.Fatal("refused LDAP save persisted a declaration or changed the manifest")
	}

	id := f.mustSave("", "configuration", kind, identifier, payload, "ldap-save")
	activationID := f.mustSave("", "activation", activationType, activation, activationPayload, "ldap-activate")
	assigned := readManifest()
	fetch(assigned.Declarations.Configurations, "configuration", identifier, kind, payload)
	fetch(assigned.Declarations.Activations, "activation", activation, activationType, activationPayload)
	remaining := assigned.Declarations
	remaining.Configurations = slices.DeleteFunc(slices.Clone(remaining.Configurations), func(item declarative.Item) bool { return item.Identifier == identifier })
	remaining.Activations = slices.DeleteFunc(slices.Clone(remaining.Activations), func(item declarative.Item) bool { return item.Identifier == activation })
	if assigned.DeclarationsToken == before.DeclarationsToken || !reflect.DeepEqual(remaining, before.Declarations) {
		t.Fatalf("manifest did not add just the LDAP configuration and activation: %+v", assigned)
	}

	// The iOS enrolment detail is the Owner's read of current account facts.
	readEnrolment := newReleaseMailReader(t, f, "")
	readLDAP := func() statusfacts.Item {
		t.Helper()
		facts := readEnrolment(f).DeviceFacts.Items
		if i := slices.IndexFunc(facts, func(item statusfacts.Item) bool { return item.StatusItem == ldapStatus }); i >= 0 {
			return facts[i]
		}
		t.Fatalf("Owner enrolment read omitted %s", ldapStatus)
		return statusfacts.Item{}
	}
	if item := readLDAP(); item.Kind != "accounts" || item.State != "unreported" || item.ReportID != nil || item.ObservedAt != nil || string(item.Value) != "null" {
		t.Fatalf("LDAP delivery without an account report appeared observed: %+v", item)
	}
	type account struct {
		Identifier string `json:"identifier"`
		DeclaredBy string `json:"declaration-identifier"`
		Host       string `json:"hostname"`
		Enabled    bool   `json:"is-enabled"`
		ReportID   string `json:"reportId"`
	}
	requireAccounts := func(item statusfacts.Item, want ...account) {
		t.Helper()
		var got []account
		if item.Kind != "accounts" || item.State != "reported" || item.ReportID == nil || item.ObservedAt == nil ||
			json.Unmarshal(item.Value, &got) != nil || !slices.Equal(got, want) {
			t.Fatalf("Owner enrolment read returned LDAP %+v and accounts %+v, want %+v", item, got, want)
		}
	}
	sendStatus(`{"StatusItems":{"management":{` + capability + `},"account":{"list":{"ldap":[` +
		`{"identifier":"` + managedAccount + `","declaration-identifier":"` + identifier + `","hostname":"ldap.example.test","is-enabled":true},` +
		`{"identifier":"` + otherAccount + `","hostname":"other-ldap.example.test","is-enabled":true}]}}},"Errors":[],"FullReport":true}`)
	observed := readLDAP()
	if observed.ReportID == nil || *observed.ReportID == "" {
		t.Fatal("LDAP account report lacks provenance")
	}
	managed := account{Identifier: managedAccount, DeclaredBy: identifier, Host: "ldap.example.test", Enabled: true, ReportID: *observed.ReportID}
	other := account{Identifier: otherAccount, Host: "other-ldap.example.test", Enabled: true, ReportID: *observed.ReportID}
	requireAccounts(observed, managed, other)

	unassign := func(id, key string) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"declarationId": id, "enrolmentId": f.identity.enrolment.String()})
		if err != nil {
			t.Fatal(err)
		}
		request := mountedSyncRequest(f.identity)
		request.URL.Path = "/api/v1/mdm/declarations/unassignments"
		request.Body = io.NopCloser(bytes.NewReader(body))
		request.ContentLength = int64(len(body))
		request.Header.Set("Idempotency-Key", "management-declarations-ldap-unassign-"+key)
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("unassign LDAP %s = HTTP %d, want 200: %s", key, response.Code, response.Body)
		}
	}
	unassign(activationID, "activation")
	unassign(id, "configuration")
	if after := readManifest(); !reflect.DeepEqual(after, before) {
		t.Fatalf("withdrawal did not restore the manifest without LDAP: %+v", after)
	}
	if out := device.checkIn(t, "declaration/configuration/"+identifier); out.Code != http.StatusNotFound || out.Body.Len() != 0 {
		t.Fatalf("withdrawn LDAP signed fetch = HTTP %d with %d bytes, want empty 404", out.Code, out.Body.Len())
	}
	// Withdrawal changes desired state. Only a report can change observed state.
	requireAccounts(readLDAP(), managed, other)
	sendStatus(`{"StatusItems":{"account":{"list":{"ldap":[{"identifier":"` + managedAccount + `","_removed":true}]}}},"Errors":[]}`)
	removed := readLDAP()
	requireAccounts(removed, other)
	if *removed.ReportID == *observed.ReportID {
		t.Fatal("LDAP list provenance did not advance to the incremental removal report")
	}
}

// The editor opens this Owner document, not the device response or a save
// receipt. Join the Go and editor checks through the same readback fixture.
func TestMDMManagementPropertyNumbersInTheMountedEditorDocument(t *testing.T) {
	t.Parallel()
	f := newManagementFixture(t)
	const identifier = "com.example.numeric-properties"
	const authored = `{"inventorySequence":9007199254740993,"calibration":[0.10000000000000000001,1.234567890123456789e1],"label":"  text  "}`
	id := f.mustSave("", "management", propertiesType, identifier, authored, "numeric-properties")

	request := mountedSyncRequest(f.identity)
	request.Method, request.URL.Path = http.MethodGet, "/api/v1/mdm/declarations/"+id+"/document"
	request.Body, request.ContentLength = http.NoBody, 0
	request.Header.Del("Content-Type")
	request.Header.Del("Idempotency-Key")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	var readback declarative.ProductivityDocument
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &readback) != nil {
		t.Fatalf("read persisted numeric properties = %d %s", response.Code, response.Body)
	}
	if revision, err := uuid.Parse(readback.RevisionID); err != nil || revision == uuid.Nil || readback.DeclarationID != id {
		t.Fatalf("readback does not identify a persisted revision of %s: %+v", id, readback)
	}

	fixture, err := os.ReadFile("../../testdata/mdm-management-properties/document.json")
	if err != nil {
		t.Fatal(err)
	}
	var editor declarative.ProductivityDocument
	if err := json.Unmarshal(fixture, &editor); err != nil {
		t.Fatal(err)
	}
	want := managementPropertyNumberValues(t, []byte(authored))
	for _, document := range []declarative.ProductivityDocument{readback, editor} {
		if document.Type != propertiesType || document.Identifier != identifier {
			t.Fatalf("unexpected editor document: %+v", document)
		}
		if got := managementPropertyNumberValues(t, document.Payload); got != want {
			t.Fatalf("numeric values = %v, want %v", got, want)
		}
	}
}

// Compare exact decimal values, not float64 conversions or JSONB spelling.
func managementPropertyNumberValues(t *testing.T, raw []byte) [3]string {
	t.Helper()
	var payload struct {
		InventorySequence json.RawMessage
		Calibration       []json.RawMessage
		Label             string
	}
	if err := json.Unmarshal(raw, &payload); err != nil || len(payload.Calibration) != 2 || payload.Label != "  text  " {
		t.Fatalf("unexpected numeric properties payload %s: %v", raw, err)
	}
	var values [3]string
	for i, token := range []json.RawMessage{payload.InventorySequence, payload.Calibration[0], payload.Calibration[1]} {
		number, ok := new(big.Rat).SetString(string(token))
		if !ok {
			t.Fatalf("not a JSON number: %s", token)
		}
		values[i] = number.RatString()
	}
	return values
}

// The device evaluates the predicate: the server stores and serves it byte for
// byte beside the property and the status item it names, and shows the result
// the device reports. The reports are constructed, not device-recorded.
func TestMDMPredicateOverAManagementPropertyAndAStatusItem(t *testing.T) {
	t.Parallel()
	f := newManagementFixture(t)
	const predicate = `(@property(groups) CONTAINS 'teacher') AND (@property(is-part-time) == FALSE) AND (@status(device.model.family) == 'Mac')`
	f.mustSave("", "management", propertiesType, "com.example.properties", appleProperties, "predicate-properties")
	f.mustSave("", "management", organisationType, "com.example.organisation", `{"Name":"Example, Inc.","Email":"admin@example.com","URL":"https://site.example.com/support"}`, "predicate-organisation")
	f.mustSave("", "configuration", configType, "com.example.passcode", `{"RequirePasscode":true}`, "predicate-configuration")
	activation, err := json.Marshal(map[string]any{"StandardConfigurations": []string{"com.example.passcode"}, "Predicate": predicate})
	if err != nil {
		t.Fatal(err)
	}
	f.mustSave("", "activation", activationType, "com.example.activation", string(activation), "predicate-activation")

	tokens := map[string]string{}
	served := f.requireServed("activation", "com.example.activation", activationType, string(activation))
	var body struct{ Predicate string }
	if err := json.Unmarshal(served.Payload, &body); err != nil || body.Predicate != predicate {
		t.Fatalf("served predicate %q, %v", body.Predicate, err)
	}
	tokens["activation"] = served.ServerToken
	tokens["properties"] = f.requireServed("management", "com.example.properties", propertiesType, appleProperties).ServerToken
	// Organisation information is served with no activation naming it.
	tokens["organisation"] = f.requireServed("management", "com.example.organisation", organisationType, `{"Name":"Example, Inc.","Email":"admin@example.com","URL":"https://site.example.com/support"}`).ServerToken
	tokens["passcode"] = f.fetch("configuration", "com.example.passcode").ServerToken

	report := func(active string, reasons string, full bool) {
		t.Helper()
		f.status(`{"StatusItems":{"management":{"declarations":{
"activations":[{"identifier":"com.example.activation","server-token":"` + tokens["activation"] + `","active":` + active + `,"valid":"valid"` + reasons + `}],
"configurations":[{"identifier":"com.example.passcode","server-token":"` + tokens["passcode"] + `","active":` + active + `,"valid":"valid"}],"assets":[],
"management":[{"identifier":"com.example.properties","server-token":"` + tokens["properties"] + `","active":false,"valid":"valid"},{"identifier":"com.example.organisation","server-token":"` + tokens["organisation"] + `","active":false,"valid":"valid"}]}},"device":{"model":{"family":"Mac"}}},"Errors":[],"FullReport":` + strconv.FormatBool(full) + `}`)
	}
	require := func(want map[string]string) map[string]httpapi.MDMDeclarationRead {
		t.Helper()
		items := f.read()
		for identifier, state := range want {
			item := items[identifier]
			if len(item.Assignments) != 1 || item.Assignments[0].Reported == nil || item.Assignments[0].Reported.State != state {
				t.Fatalf("%s = %+v, want %s", identifier, item, state)
			}
		}
		return items
	}
	report("true", "", true)
	require(map[string]string{"com.example.activation": "matched", "com.example.passcode": "matched", "com.example.properties": "matched", "com.example.organisation": "matched"})

	// A failed predicate: the activation is valid and inactive, and says why.
	report("false", `,"reasons":[{"code":"Error.PredicateFailed","description":"The predicate evaluated to false.","details":{"Predicate":"groups"}}]`, true)
	items := require(map[string]string{"com.example.activation": "inactive", "com.example.passcode": "inactive", "com.example.properties": "matched", "com.example.organisation": "matched"})
	reported := items["com.example.activation"].Assignments[0].Reported
	if len(reported.Reasons) != 1 || reported.Reasons[0].Code != "Error.PredicateFailed" || reported.Reasons[0].Description != "The predicate evaluated to false." || string(reported.Reasons[0].Details) != `{"Predicate":"groups"}` {
		t.Fatalf("reported reasons = %+v", reported.Reasons)
	}
	// The configuration library rolls the same states up.
	library := f.library()
	for identifier, want := range map[string]builderread.LibraryTargets{
		"com.example.properties":   {Total: 1, OK: 1},
		"com.example.organisation": {Total: 1, OK: 1},
		"com.example.activation":   {Total: 1, Warn: 1},
		"com.example.passcode":     {Total: 1, Warn: 1},
	} {
		if library[identifier] != want {
			t.Errorf("library %s = %+v, want %+v", identifier, library[identifier], want)
		}
	}

	// An unrelated item error does not supersede the last declaration report.
	f.status(`{"StatusItems":{},"Errors":[{"StatusItem":"device.model.family"}],"FullReport":false}`)
	require(map[string]string{"com.example.activation": "inactive"})

	// An explicit error on management.declarations means the device could not
	// return that item. Do not present the old predicate result as current.
	f.status(`{"StatusItems":{},"Errors":[{"StatusItem":"management.declarations","Reasons":[{"Code":"example.unavailable"}]}],"FullReport":false}`)
	requireUnavailable := func() {
		t.Helper()
		assignments := f.read()["com.example.activation"].Assignments
		if len(assignments) != 1 {
			t.Fatalf("declaration item error changed the assignment count: %d", len(assignments))
		}
		if got := assignments[0].Reported; got != nil {
			t.Fatalf("declaration item error left current predicate evidence: %+v", got)
		}
	}
	requireUnavailable()
	f.status(`{"StatusItems":{},"Errors":[],"FullReport":false}`)
	requireUnavailable()
	f.requireServed("activation", "com.example.activation", activationType, string(activation))

	// A later partial report with the item can show the predicate result again.
	report("false", `,"reasons":[{"code":"Error.PredicateFailed"}]`, false)
	require(map[string]string{"com.example.activation": "inactive"})
}

func (f *managementFixture) library() map[string]builderread.LibraryTargets {
	f.t.Helper()
	ctx := context.Background()
	tx, err := f.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	library, err := builderread.ReadLibraryScoped(ctx, tx, time.Now(), false, "", nil, builderread.Scope{})
	if err != nil {
		f.t.Fatal(err)
	}
	targets := map[string]builderread.LibraryTargets{}
	for _, item := range library.Items {
		targets[item.Identifier] = item.Targets
	}
	return targets
}

// A server-capabilities row stored before the type was reserved stays visible
// and reads pending, as any declaration the device is not served does, until it
// is unassigned. The server's own declaration is not in the library.
func TestMDMStoredServerCapabilitiesRowReadsPending(t *testing.T) {
	t.Parallel()
	f := newManagementFixture(t)
	ctx := context.Background()
	exec := func(query string, arguments ...any) {
		t.Helper()
		if _, err := f.harness.MigrationPool().Exec(ctx, query, arguments...); err != nil {
			t.Fatal(err)
		}
	}
	const identifier = "com.example.older-capabilities"
	declaration, revision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'management','com.apple.management.server-capabilities',$2)`, declaration, identifier)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"Version":"9.9.9","SupportedFeatures":{}}')`, revision, declaration)
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declaration, f.identity.enrolment)

	const derived = "com.brewmdm.server-capabilities"
	served := f.fetch("management", derived)
	f.status(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[],"assets":[],"management":[{"identifier":"` + derived + `","server-token":"` + served.ServerToken + `","active":false,"valid":"valid"}]}}},"Errors":[],"FullReport":true}`)
	if items := f.device("declaration-items", nil); bytes.Contains(items, []byte(identifier)) || !bytes.Contains(items, []byte(served.ServerToken)) {
		t.Fatalf("declaration-items = %s", items)
	}
	library := f.library()
	if want := (builderread.LibraryTargets{Total: 1, Warn: 1}); library[identifier] != want {
		t.Fatalf("library = %+v, want %+v", library[identifier], want)
	}
	if _, listed := library[derived]; listed {
		t.Fatal("the library lists the server's own declaration")
	}
	if err := f.engine.Unassign(ctx, declaration, f.identity.enrolment); err != nil {
		t.Fatalf("unassign: %v", err)
	}
	if library = f.library(); library[identifier] != (builderread.LibraryTargets{}) {
		t.Fatalf("library after unassign = %+v", library[identifier])
	}
}

package deviceread

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Constructed from the pinned Apple schemas (management.client-capabilities,
// status-subscriptions, passcode.is-compliant and passcode.is-present), not
// from a device recording.
const iosPasscodeCapabilities = `{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions","com.apple.configuration.passcode.settings","com.apple.configuration.app.settings"],"activations":["com.apple.activation.simple"]},"status-items":["passcode.is-compliant","passcode.is-present","app.managed.list","account.list.exchange"]}}`

type iosPhone struct {
	channel   string
	enrolment uuid.UUID
	signer    []byte
}

func seedIOSPhone(ctx context.Context, t *testing.T, h *testdb.Harness, channel string, supervised bool) iosPhone {
	t.Helper()
	enrolment := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'iOS','27.0','ios','iPhone',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally,ddm_client_capabilities) VALUES ($1,$2,$2,'device',true,$3,'topic','magic','aa',1,$4::jsonb)`, enrolment, channel, supervised, iosPasscodeCapabilities); err != nil {
		t.Fatal(err)
	}
	// The subscription fixture advertises accepted raw capabilities, but has no
	// typed device-status projection yet. Keep that independent read precondition.
	if _, err := h.MigrationPool().Exec(ctx, `WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id`, enrolment); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(135), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return iosPhone{channel: channel, enrolment: enrolment, signer: der}
}

func (phone iosPhone) request(endpoint string, data []byte) declarative.Request {
	return declarative.Request{EnrolmentID: phone.enrolment, Channel: mdm.EnrolmentChannel{NormalisedID: phone.channel, DeviceChannelID: phone.channel, Type: "device"}, Endpoint: endpoint, SignerCertificateDER: phone.signer, Data: data}
}

func passcodeFact(t *testing.T, facts statusfacts.DeviceFacts, name string) statusfacts.Item {
	t.Helper()
	for _, item := range facts.Items {
		if item.StatusItem == name {
			return item
		}
	}
	t.Fatalf("%s absent from %d typed items", name, len(facts.Items))
	return statusfacts.Item{}
}

func TestIOSEnrolmentReadsCurrentRawStatusAlongsideTypedFacts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	phone := seedIOSPhone(ctx, t, h, "ios-raw-status", true)
	other := seedIOSPhone(ctx, t, h, "ios-other-status", false)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	for _, target := range []iosPhone{phone, other} {
		if err := engine.Enable(ctx, target.enrolment, "ios-raw-status-test"); err != nil {
			t.Fatal(err)
		}
	}
	post := func(target iosPhone, body string) {
		t.Helper()
		if _, err := engine.Serve(ctx, target.request("status", []byte(body))); err != nil {
			t.Fatal(err)
		}
	}
	const health = "device.system.health"
	// Apple's release example reports Camera, Display and FaceID. Omitted
	// components do not describe the hardware or imply a healthy result.
	post(phone, `{"FullReport":true,"StatusItems":{"device":{"system":{"health":{"Camera":"ok","Display":"ok","FaceID":"ok"}}},"passcode.is-present":true,"mdm.push-token":"fixture-marker"},"Errors":[]}`)
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	read := func(id uuid.UUID) (EnrolmentDetail, []MDMDeclarativeFact) {
		t.Helper()
		detail, err := service.Enrolment(ctx, browser, id.String())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(detail)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			StatusFacts []MDMDeclarativeFact `json:"statusFacts"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "fixture-marker") {
			t.Fatal("credential material reached the enrolment read")
		}
		return detail, wire.StatusFacts
	}
	detail, raw := read(phone.enrolment)
	if fact := passcodeFact(t, detail.DeviceFacts, "passcode.is-present"); fact.State != "reported" || string(fact.Value) != "true" || fact.ReportID == nil {
		t.Fatalf("typed passcode evidence = %+v", fact)
	}
	assertHealth := func(rows []MDMDeclarativeFact, expected map[string]string) {
		t.Helper()
		index := slices.IndexFunc(rows, func(fact MDMDeclarativeFact) bool { return fact.Path == health })
		if index < 0 {
			t.Fatal("current system health row is missing")
		}
		fact := rows[index]
		var value map[string]string
		if err := json.Unmarshal(fact.Value, &value); err != nil || !maps.Equal(value, expected) || (value == nil) != (expected == nil) || fact.Source != health || fact.ObservedAt.IsZero() {
			t.Fatalf("system health evidence = %+v, want components %v", fact, expected)
		}
	}
	assertNoHealth := func(id uuid.UUID) {
		t.Helper()
		if _, rows := read(id); slices.ContainsFunc(rows, func(fact MDMDeclarativeFact) bool { return fact.Path == health }) {
			t.Fatalf("ineligible or unreported system health read as observed on %s", id)
		}
	}
	initial := map[string]string{"Camera": "ok", "Display": "ok", "FaceID": "ok"}
	assertHealth(raw, initial)
	assertNoHealth(other.enrolment)

	post(phone, `{"StatusItems":{"passcode.is-present":false},"Errors":[]}`)
	_, raw = read(phone.enrolment)
	assertHealth(raw, initial)
	post(phone, `{"StatusItems":{"device.system.health":{"Camera":"ok"}},"Errors":[{"StatusItem":"device.system.health","Reasons":[{"Code":"status-unavailable"}]}]}`)
	_, raw = read(phone.enrolment)
	assertHealth(raw, nil)

	post(other, `{"StatusItems":{"device.system.health":{"FaceID":"ok"}},"Errors":[]}`)
	assertNoHealth(other.enrolment)
	post(phone, `{"FullReport":true,"StatusItems":{"passcode.is-present":true},"Errors":[]}`)
	assertNoHealth(phone.enrolment)
	post(phone, `{"StatusItems":{"device.system.health":{"Display":"pending-repair"}},"Errors":[]}`)
	_, raw = read(phone.enrolment)
	assertHealth(raw, map[string]string{"Display": "pending-repair"})
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, phone.channel); err != nil {
		t.Fatal(err)
	}
	if detail, rows := read(phone.enrolment); len(rows) != 0 || detail.DeclarativeStatus != "unavailable" {
		t.Fatal("stale-generation facts survived on the enrolment response")
	}
}

// AC1 and AC2 of the iOS declarative family on one supervised phone: the
// operator authors passcode and app launch policy through the real save, the
// phone is asked for its passcode facts among every advertised iOS item, and the accepted
// report reads back per enrolment, until the authentication generation moves.
func TestIOSPasscodeComplianceIsSubscribedIngestedAndReadPerEnrolment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	phone := seedIOSPhone(ctx, t, h, "ios-passcode-supervised", true)
	unsupervised := seedIOSPhone(ctx, t, h, "ios-passcode-unsupervised", false)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	for _, id := range []uuid.UUID{phone.enrolment, unsupervised.enrolment} {
		if err := engine.Enable(ctx, id, "ios-passcode-test"); err != nil {
			t.Fatal(err)
		}
	}

	save := func(class, kind, identifier, payload string, enrolments ...uuid.UUID) error {
		_, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: class, DeclarationType: kind, Identifier: identifier, Payload: []byte(payload), EnrolmentIDs: enrolments})
		return err
	}
	if err := save("configuration", "com.apple.configuration.passcode.settings", "com.example.ios.passcode", `{"RequirePasscode":true,"MinimumLength":6,"MaximumFailedAttempts":8}`, phone.enrolment, unsupervised.enrolment); err != nil {
		t.Fatalf("passcode policy refused: %v", err)
	}
	if err := save("configuration", "com.apple.configuration.app.settings", "com.example.ios.apps", `{"Allowed":{"DeniedApps":["com.example.denied"]},"Privacy":{"PermissionDefaults":{"com.example.scanner":{"OrganizationJustification":"Document scanning","Camera":"Allow"}}}}`, phone.enrolment); err != nil {
		t.Fatalf("app launch policy refused on a supervised phone: %v", err)
	}
	if err := save("configuration", "com.apple.configuration.app.settings", "com.example.ios.apps.unsupervised", `{"Allowed":{"DeniedApps":["com.example.denied"]}}`, unsupervised.enrolment); !errors.Is(err, schema.ErrSupervisionRequired) {
		t.Fatalf("app launch policy on an unsupervised phone: %v, want ErrSupervisionRequired", err)
	}
	if err := save("configuration", "com.apple.configuration.app.settings", "com.example.ios.apps.floor", `{"Allowed":{"AllowedBinaries":[{"TeamID":"EXAMPLE"}]}}`, phone.enrolment); err == nil {
		t.Fatal("a macOS-only app.settings key was accepted for an iPhone")
	}

	// The manifest carries the server-owned subscription pair, and the
	// subscription names exactly the passcode facts.
	response, err := engine.Serve(ctx, phone.request("declaration-items", nil))
	if err != nil {
		t.Fatal(err)
	}
	var manifest declarative.Manifest
	if err := json.Unmarshal(response.Body, &manifest); err != nil {
		t.Fatal(err)
	}
	subscription := "com.brewmdm.status-subscriptions." + phone.enrolment.String()
	found := false
	for _, configuration := range manifest.Declarations.Configurations {
		found = found || configuration.Identifier == subscription
	}
	if !found || len(manifest.Declarations.Activations) != 1 {
		t.Fatalf("iOS manifest lacks the subscription pair: %s", response.Body)
	}
	response, err = engine.Serve(ctx, phone.request("declaration/configuration/"+subscription, nil))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Payload struct{ StatusItems []struct{ Name string } }
	}
	if err := json.Unmarshal(response.Body, &envelope); err != nil {
		t.Fatal(err)
	}
	// BMC-0439: the phone is asked for everything it advertises that the
	// generated iOS registry allows, the passcode facts among them.
	var names []string
	for _, item := range envelope.Payload.StatusItems {
		names = append(names, item.Name)
	}
	if strings.Join(names, ",") != "account.list.exchange,app.managed.list,passcode.is-compliant,passcode.is-present" {
		t.Fatalf("subscription is not every advertised iOS item: %s", response.Body)
	}

	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	detail, err := service.Enrolment(ctx, browser, phone.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if detail.DeclarativeStatus == "observed" {
		t.Fatal("enrolment read observed before a projected device-status report")
	}

	report := func(raw string) {
		t.Helper()
		if _, err := engine.Serve(ctx, phone.request("status", []byte(raw))); err != nil {
			t.Fatal(err)
		}
	}
	report(`{"StatusItems":{"passcode.is-compliant":false,"passcode.is-present":true},"Errors":[]}`)
	detail, err = service.Enrolment(ctx, browser, phone.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if detail.DeclarativeStatus != "observed" || detail.DeviceFacts.SchemaVersion != statusfacts.CurrentSchemaVersion {
		t.Fatalf("status=%q version=%d", detail.DeclarativeStatus, detail.DeviceFacts.SchemaVersion)
	}
	compliant, present := passcodeFact(t, detail.DeviceFacts, "passcode.is-compliant"), passcodeFact(t, detail.DeviceFacts, "passcode.is-present")
	if compliant.State != "reported" || string(compliant.Value) != "false" || compliant.ReportID == nil || compliant.ObservedAt == nil {
		t.Fatalf("compliant = %+v", compliant)
	}
	if present.State != "reported" || string(present.Value) != "true" {
		t.Fatalf("present = %+v", present)
	}

	// An item error is not a stale value: usability is withdrawn, the sibling stays.
	report(`{"StatusItems":{},"Errors":[{"StatusItem":"passcode.is-compliant","Reasons":[{"Code":"Error.ItemUnavailable"}]}]}`)
	detail, err = service.Enrolment(ctx, browser, phone.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if item := passcodeFact(t, detail.DeviceFacts, "passcode.is-compliant"); item.State != "invalid" || string(item.Value) != "null" {
		t.Fatalf("errored item = %+v", item)
	}
	if item := passcodeFact(t, detail.DeviceFacts, "passcode.is-present"); item.State != "reported" {
		t.Fatalf("sibling = %+v", item)
	}
	report(`{"StatusItems":{"passcode.is-compliant":true},"Errors":[]}`)

	// Reauthentication moves the generation: the old report proves nothing,
	// for the owner read as much as for any predicate.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, phone.channel); err != nil {
		t.Fatal(err)
	}
	detail, err = service.Enrolment(ctx, browser, phone.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if detail.DeclarativeStatus == "observed" {
		t.Fatal("a stale-generation passcode report was presented as current")
	}
	for _, item := range detail.DeviceFacts.Items {
		if item.State != "unreported" {
			t.Fatalf("stale-generation fact survived: %+v", item)
		}
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, observed, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, phone.enrolment); err != nil || observed {
		t.Fatalf("shared reader observed=%v err=%v for a stale generation", observed, err)
	}
	report(`{"StatusItems":{"passcode.is-compliant":true,"passcode.is-present":true},"Errors":[],"FullReport":true}`)
	detail, err = service.Enrolment(ctx, browser, phone.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if item := passcodeFact(t, detail.DeviceFacts, "passcode.is-compliant"); item.State != "reported" || string(item.Value) != "true" {
		t.Fatalf("fresh-generation report not read: %+v", item)
	}
}

package deviceread

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedMacEndpoint seeds a macOS enrolment through the same columns the iOS seed
// uses, so the two differ only in the platform discriminator.
func seedMacEndpoint(ctx context.Context, t *testing.T, h *testdb.Harness, channel string) iosPhone {
	t.Helper()
	enrolment := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','27.0','macos','Mac',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,true,'topic','magic','aa',1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(410), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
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

func typedItem(facts statusfacts.DeviceFacts, name string) (statusfacts.Item, bool) {
	for _, item := range facts.Items {
		if item.StatusItem == name {
			return item, true
		}
	}
	return statusfacts.Item{}, false
}

// BMC-0410's filter admits the widened iOS subscription (BMC-0439 AC4): an
// iPhone's account, managed-app, operating-system and new device-metadata items
// are stored typed, while the Mac-only items it volunteers are still dropped,
// counted, and never reach a read.
func TestIPhoneTypedIngestStoresTheWidenedSubscriptionAndDropsMacOnlyItems(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	phone := seedIOSPhone(ctx, t, h, "ios-volunteer", true)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, phone.enrolment, "typed-platform-test"); err != nil {
		t.Fatal(err)
	}
	// Constructed from the pinned Apple status-item schemas, not a recording.
	report := `{"StatusItems":{"passcode.is-compliant":true,"passcode.is-present":true,` +
		`"account.list.exchange":[{"identifier":"account-one","visible-name":"Subscribed Name","username":"subscribed-user@example.invalid"}],` +
		`"app.managed.list":[{"identifier":"com.example.managed"}],` +
		`"device.operating-system.version":"27.0",` +
		`"device.identifier.serial-number":"SYNTHETIC-SERIAL","device.identifier.udid":"SYNTHETIC-UDID","device.model.marketing-name":"iPhone Example",` +
		`"mdm.is-shared-ipad":false,"enhanced-logging.status":"none",` +
		`"package.list":[{"identifier":"com.example.volunteered-package"}],` +
		`"diskmanagement.filevault.enabled":true,` +
		`"services.background-task":[{"identifier":"volunteered-task","uid":0,"path":"/volunteered","state":"enabled","type":"daemon"}]},"Errors":[],"FullReport":true}`
	if _, err := engine.Serve(ctx, phone.request("status", []byte(report))); err != nil {
		t.Fatal(err)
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
	if detail.DeclarativeStatus != "observed" || detail.DeviceFacts.SchemaVersion != statusfacts.CurrentSchemaVersion {
		t.Fatalf("status=%q version=%d", detail.DeclarativeStatus, detail.DeviceFacts.SchemaVersion)
	}
	for name, want := range map[string]string{
		"passcode.is-compliant":           `true`,
		"passcode.is-present":             `true`,
		"device.operating-system.version": `"27.0"`,
		"device.identifier.serial-number": `"SYNTHETIC-SERIAL"`,
		"device.identifier.udid":          `"SYNTHETIC-UDID"`,
		"device.model.marketing-name":     `"iPhone Example"`,
		"mdm.is-shared-ipad":              `false`,
		"enhanced-logging.status":         `"none"`,
	} {
		if item, ok := typedItem(detail.DeviceFacts, name); !ok || item.State != "reported" || string(item.Value) != want {
			t.Errorf("subscribed item %s: %+v present=%v", name, item, ok)
		}
	}
	for _, name := range []string{"account.list.exchange", "app.managed.list"} {
		if item, ok := typedItem(detail.DeviceFacts, name); !ok || item.State != "reported" {
			t.Errorf("subscribed list %s was not stored: %+v present=%v", name, item, ok)
		}
	}
	for _, name := range []string{"package.list", "diskmanagement.filevault.enabled", "services.background-task"} {
		item, ok := typedItem(detail.DeviceFacts, name)
		if !ok || item.State != "unreported" || item.ObservedAt != nil || item.ReportID != nil || string(item.Value) != "null" {
			t.Fatalf("Mac-only %s was stored typed for an iPhone: %+v present=%v", name, item, ok)
		}
	}
	var stored string
	var dropped int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT facts.device_facts::text, ingest.dropped_tally FROM mdm_enrolment_device_facts facts JOIN mdm_declaration_status_ingest ingest ON ingest.enrolment_id=facts.enrolment_id WHERE facts.enrolment_id=$1`, phone.enrolment).Scan(&stored, &dropped); err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"com.example.volunteered-package", "volunteered-task", "/volunteered"} {
		if strings.Contains(stored, leaked) {
			t.Fatalf("the stored typed projection retains a volunteered Mac-only value %q", leaked)
		}
	}
	if !strings.Contains(stored, "subscribed-user@example.invalid") {
		t.Fatal("a subscribed account list was not stored")
	}
	if dropped != 3 {
		t.Fatalf("dropped tally = %d, want the three Mac-only typed items counted", dropped)
	}
}

// The pinned release device.power.battery-health.yaml allows this status item
// on a supervised iPhone's system scope. The reports are synthetic.
func TestReleaseBatteryHealthStatusIngestionReadLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	phone := seedIOSPhone(ctx, t, h, "release-battery-health", true)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, phone.enrolment, "release-battery-health-test"); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	const name = "device.power.battery-health"
	seenReports := map[string]bool{}
	for _, step := range []struct {
		label, report, state, value string
	}{
		{"full report", `{"StatusItems":{"device.power.battery-health":"normal"},"Errors":[],"FullReport":true}`, "reported", `"normal"`},
		{"incremental update", `{"StatusItems":{"device.power.battery-health":"service-recommended"},"Errors":[],"FullReport":false}`, "reported", `"service-recommended"`},
		{"item error", `{"StatusItems":{},"Errors":[{"StatusItem":"device.power.battery-health","Reasons":[{"Code":"unavailable"}]}],"FullReport":false}`, "invalid", `null`},
	} {
		if _, err := engine.Serve(ctx, phone.request("status", []byte(step.report))); err != nil {
			t.Fatalf("%s: serve status: %v", step.label, err)
		}
		// This service reads the persisted, current-generation typed projection.
		detail, err := service.Enrolment(ctx, browser, phone.enrolment.String())
		if err != nil {
			t.Fatalf("%s: read enrolment: %v", step.label, err)
		}
		item, ok := typedItem(detail.DeviceFacts, name)
		if detail.DeclarativeStatus != "observed" || !ok || item.Kind != "string" || item.State != step.state || string(item.Value) != step.value {
			t.Fatalf("%s: declarative status=%q, %s present=%t kind=%q state=%q value=%s; want observed %s %s", step.label, detail.DeclarativeStatus, name, ok, item.Kind, item.State, item.Value, step.state, step.value)
		}
		if item.ObservedAt == nil || item.ObservedAt.IsZero() || item.ReportID == nil || *item.ReportID == "" || seenReports[*item.ReportID] {
			t.Fatalf("%s: missing or reused typed report provenance", step.label)
		}
		seenReports[*item.ReportID] = true
	}
}

// AC2 and AC3: a Mac read carries no iOS-only typed item, whether or not any
// report arrived, while an iPhone read of the same schema still carries them.
// A Mac that volunteers a passcode item has it dropped like any unsubscribed one.
func TestMacReadOmitsIOSOnlyTypedItems(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "mac-read-omits")
	phone := seedIOSPhone(ctx, t, h, "ios-read-keeps", true)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	for _, id := range []uuid.UUID{mac.enrolment, phone.enrolment} {
		if err := engine.Enable(ctx, id, "typed-platform-test"); err != nil {
			t.Fatal(err)
		}
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	iosOnly := []string{"passcode.is-compliant", "passcode.is-present", "mdm.is-return-to-service", "mdm.is-shared-ipad"}
	assertMacView := func(label string, facts statusfacts.DeviceFacts) {
		t.Helper()
		for _, name := range iosOnly {
			if _, ok := typedItem(facts, name); ok {
				t.Fatalf("%s: a Mac read carries the iOS-only item %s", label, name)
			}
		}
		if err := statusfacts.Validate(facts); err != nil {
			t.Fatalf("%s: the Mac view is not a registered document: %v", label, err)
		}
		if facts.SchemaVersion != statusfacts.SchemaVersionV6 {
			t.Fatalf("%s: a Mac read is version %d, want the Mac view %d", label, facts.SchemaVersion, statusfacts.SchemaVersionV6)
		}
		for _, name := range []string{"device.identifier.serial-number", "device.model.family", "enhanced-logging.status"} {
			if _, ok := typedItem(facts, name); !ok {
				t.Fatalf("%s: the Mac read lacks %s, which macOS supports", label, name)
			}
		}
	}
	before, err := service.Enrolment(ctx, browser, mac.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	assertMacView("unreported", before.DeviceFacts)

	report := `{"StatusItems":{"device.operating-system.version":"27.0","passcode.is-present":true,"mdm.is-shared-ipad":true},"Errors":[],"FullReport":true}`
	if _, err := engine.Serve(ctx, mac.request("status", []byte(report))); err != nil {
		t.Fatal(err)
	}
	after, err := service.Enrolment(ctx, browser, mac.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if after.DeclarativeStatus != "observed" {
		t.Fatalf("Mac declarative status = %q", after.DeclarativeStatus)
	}
	assertMacView("reported", after.DeviceFacts)
	if item, ok := typedItem(after.DeviceFacts, "device.operating-system.version"); !ok || item.State != "reported" || string(item.Value) != `"27.0"` {
		t.Fatalf("a subscribed Mac item was lost: %+v present=%v", item, ok)
	}
	var raw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, mac.enrolment).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	persisted, err := statusfacts.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if item, ok := typedItem(persisted, "passcode.is-present"); !ok || item.State != "unreported" || string(item.Value) != "null" {
		t.Fatalf("a Mac-volunteered passcode item was stored typed: %+v present=%v", item, ok)
	}

	// The same read of an iPhone keeps the iOS-only items.
	if _, err := engine.Serve(ctx, phone.request("status", []byte(`{"StatusItems":{"passcode.is-present":true},"Errors":[],"FullReport":true}`))); err != nil {
		t.Fatal(err)
	}
	ios, err := service.Enrolment(ctx, browser, phone.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range iosOnly {
		if _, ok := typedItem(ios.DeviceFacts, name); !ok {
			t.Fatalf("an iPhone read lost %s", name)
		}
	}
	if err := statusfacts.Validate(ios.DeviceFacts); err != nil {
		t.Fatalf("iPhone view: %v", err)
	}
}

// A platform that cannot be resolved at ingest is unknown, not unsubscribed: the
// report's typed items are dropped and counted, and what the enrolment already
// held survives, so a device row missing its operating system never erases a
// Mac's facts.
func TestUnresolvedPlatformAtIngestKeepsTheStoredProjection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "mac-unresolved")
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, mac.enrolment, "typed-platform-test"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, mac.request("status", []byte(`{"StatusItems":{"device.operating-system.version":"27.0"},"Errors":[],"FullReport":true}`))); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET operating_system=NULL, platform=NULL, model_family=NULL WHERE device_channel_id=$1`, mac.channel); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, mac.request("status", []byte(`{"StatusItems":{"device.operating-system.version":"28.0"},"Errors":[]}`))); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	detail, err := service.Enrolment(ctx, browser, mac.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if item, ok := typedItem(detail.DeviceFacts, "device.operating-system.version"); !ok || item.State != "reported" || string(item.Value) != `"27.0"` {
		t.Fatalf("the stored projection was erased or replaced: %+v present=%v", item, ok)
	}
	var dropped int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT dropped_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, mac.enrolment).Scan(&dropped); err != nil || dropped != 1 {
		t.Fatalf("dropped tally = %d err=%v, want the unresolvable report's one typed item", dropped, err)
	}
}

// BMC-0449: a Mac's subscription is every status item macOS supports, so the
// typed ingest stores the device identity, model and enhanced-logging items a
// Mac reports, drops the iOS-only items it volunteers, and a Mac read presents
// the Mac view (version 6) with the new items and none of the iOS-only ones.
func TestMacTypedIngestStoresTheWidenedSubscriptionAndDropsIOSOnlyItems(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "mac-widened")
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, mac.enrolment, "typed-platform-test"); err != nil {
		t.Fatal(err)
	}
	// Constructed from the pinned Apple status-item schemas, not a recording.
	report := `{"StatusItems":{"device.operating-system.version":"27.0",` +
		`"device.identifier.serial-number":"SYNTHETIC-SERIAL","device.identifier.udid":"SYNTHETIC-UDID",` +
		`"device.model.family":"Mac","device.model.marketing-name":"Mac Example","device.model.identifier":"Mac00,0",` +
		`"device.operating-system.family":"macOS","enhanced-logging.status":"none",` +
		`"passcode.is-compliant":true,"passcode.is-present":true,"mdm.is-return-to-service":false,"mdm.is-shared-ipad":false},"Errors":[],"FullReport":true}`
	if _, err := engine.Serve(ctx, mac.request("status", []byte(report))); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	detail, err := service.Enrolment(ctx, browser, mac.enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if detail.DeviceFacts.SchemaVersion != statusfacts.SchemaVersionV6 {
		t.Fatalf("a Mac read is version %d, want the Mac view %d", detail.DeviceFacts.SchemaVersion, statusfacts.SchemaVersionV6)
	}
	for name, want := range map[string]string{
		"device.operating-system.version": `"27.0"`,
		"device.identifier.serial-number": `"SYNTHETIC-SERIAL"`,
		"device.identifier.udid":          `"SYNTHETIC-UDID"`,
		"device.model.family":             `"Mac"`,
		"device.model.marketing-name":     `"Mac Example"`,
		"device.model.identifier":         `"Mac00,0"`,
		"device.operating-system.family":  `"macOS"`,
		"enhanced-logging.status":         `"none"`,
	} {
		if item, ok := typedItem(detail.DeviceFacts, name); !ok || item.State != "reported" || string(item.Value) != want {
			t.Errorf("subscribed Mac item %s: %+v present=%v", name, item, ok)
		}
	}
	for _, name := range []string{"passcode.is-compliant", "passcode.is-present", "mdm.is-return-to-service", "mdm.is-shared-ipad"} {
		if _, ok := typedItem(detail.DeviceFacts, name); ok {
			t.Errorf("a Mac read carries the iOS-only item %s", name)
		}
	}
	var raw []byte
	var dropped int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT facts.device_facts, ingest.dropped_tally FROM mdm_enrolment_device_facts facts JOIN mdm_declaration_status_ingest ingest ON ingest.enrolment_id=facts.enrolment_id WHERE facts.enrolment_id=$1`, mac.enrolment).Scan(&raw, &dropped); err != nil {
		t.Fatal(err)
	}
	stored, err := statusfacts.Decode(raw)
	if err != nil || stored.SchemaVersion != statusfacts.CurrentSchemaVersion {
		t.Fatalf("the stored projection is not the current document: version=%d err=%v", stored.SchemaVersion, err)
	}
	for _, name := range []string{"passcode.is-compliant", "passcode.is-present", "mdm.is-return-to-service", "mdm.is-shared-ipad"} {
		if item, ok := typedItem(stored, name); !ok || item.State != "unreported" || string(item.Value) != "null" {
			t.Errorf("a Mac-volunteered iOS-only item %s was stored typed: %+v present=%v", name, item, ok)
		}
	}
	if dropped != 4 {
		t.Fatalf("dropped tally = %d, want the four iOS-only typed items counted", dropped)
	}
}

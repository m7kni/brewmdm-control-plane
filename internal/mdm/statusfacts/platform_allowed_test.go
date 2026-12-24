package statusfacts

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
)

// everyTypedItem is the allowed set of a test that exercises projection
// mechanics rather than a platform: every item of the current registry.
func everyTypedItem() []string {
	names := make([]string, 0, len(registryDefinitions))
	for _, d := range registryDefinitions {
		names = append(names, d.Name)
	}
	return names
}

func itemNamed(t *testing.T, document DeviceFacts, name string) Item {
	t.Helper()
	for _, item := range document.Items {
		if item.StatusItem == name {
			return item
		}
	}
	t.Fatalf("%s is not an item of the document", name)
	return Item{}
}

var volunteeredAccount = json.RawMessage(`[{"identifier":"account-one","visible-name":"Volunteered Name","username":"volunteered-user@example.invalid"}]`)

// AC1 and AC3: an iPhone subscribed to the passcode facts that volunteers
// account lists has them dropped, never stored typed; its subscription stays.
func TestApplyDropsVolunteeredItemsOutsideTheAllowedSet(t *testing.T) {
	passcode := []string{"passcode.is-compliant", "passcode.is-present"}
	at := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	report := uuid.New()
	items := []ItemValue{
		{Name: "passcode.is-compliant", Value: json.RawMessage(`false`)},
		{Name: "account.list.exchange", Value: volunteeredAccount},
		{Name: "account.list.google", Value: volunteeredAccount},
		{Name: "device.operating-system.version", Value: json.RawMessage(`"27.0"`)},
		{Name: "not.a.typed.item", Value: json.RawMessage(`"x"`)},
	}
	for _, full := range []bool{true, false} {
		document, err := Apply(DeviceFacts{}, items, full, report, at, passcode)
		if err != nil {
			t.Fatal(err)
		}
		if got := itemNamed(t, document, "passcode.is-compliant"); got.State != "reported" || string(got.Value) != "false" {
			t.Fatalf("full=%v subscribed item lost: %+v", full, got)
		}
		for _, name := range []string{"account.list.exchange", "account.list.google", "device.operating-system.version"} {
			if got := itemNamed(t, document, name); got.State != "unreported" || got.ObservedAt != nil || got.ReportID != nil || string(got.Value) != "null" {
				t.Fatalf("full=%v volunteered %s stored typed: %+v", full, name, got)
			}
		}
		encoded, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		for _, leaked := range []string{"volunteered-user@example.invalid", "Volunteered Name", "account-one"} {
			if bytes.Contains(encoded, []byte(leaked)) {
				t.Fatalf("full=%v the document retains %q", full, leaked)
			}
		}
	}
	if got := Disallowed(items, passcode); !reflect.DeepEqual(got, []string{"account.list.exchange", "account.list.google", "device.operating-system.version"}) {
		t.Fatalf("Disallowed = %v, want the three known typed items outside the allowed set, once each, by name", got)
	}
	if got := Disallowed(append(items, items[1]), passcode); len(got) != 3 {
		t.Fatalf("a repeated item was counted twice: %v", got)
	}
}

// An item stored before the rule existed is shed on the next report, whether it
// is full or incremental, while the allowed items keep their provenance.
func TestApplyShedsPreviouslyStoredItemsOutsideTheAllowedSet(t *testing.T) {
	at := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	first := uuid.New()
	previous, err := Apply(DeviceFacts{}, []ItemValue{
		{Name: "account.list.exchange", Value: volunteeredAccount},
		{Name: "passcode.is-present", Value: json.RawMessage(`true`)},
	}, true, first, at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	if itemNamed(t, previous, "account.list.exchange").State != "reported" {
		t.Fatal("fixture did not store the account list")
	}
	next, err := Apply(previous, nil, false, uuid.New(), at.Add(time.Minute), []string{"passcode.is-compliant", "passcode.is-present"})
	if err != nil {
		t.Fatal(err)
	}
	if got := itemNamed(t, next, "account.list.exchange"); got.State != "unreported" || string(got.Value) != "null" {
		t.Fatalf("the stored account list survived: %+v", got)
	}
	if got := itemNamed(t, next, "passcode.is-present"); got.State != "reported" || got.ReportID == nil || *got.ReportID != first.String() {
		t.Fatalf("an allowed item lost its provenance: %+v", got)
	}
}

func TestApplyWithNoAllowedItemsStoresNothing(t *testing.T) {
	at := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	for _, allowed := range [][]string{nil, {}} {
		document, err := Apply(DeviceFacts{}, []ItemValue{{Name: "passcode.is-present", Value: json.RawMessage(`true`)}, {Name: "device.operating-system.version", Value: json.RawMessage(`"27.0"`)}}, true, uuid.New(), at, allowed)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range document.Items {
			if item.State != "unreported" {
				t.Fatalf("allowed=%v stored %+v", allowed, item)
			}
		}
	}
}

func TestPlatformViewRestrictsToTheRegisteredVersionOfTheApplicableItems(t *testing.T) {
	three, err := DefinitionsForVersion(3)
	if err != nil {
		t.Fatal(err)
	}
	var macItems []string
	for _, d := range three {
		macItems = append(macItems, d.Name)
	}
	at := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	report := uuid.New()
	current, err := Apply(DeviceFacts{}, []ItemValue{{Name: "device.operating-system.version", Value: json.RawMessage(`"27.0"`)}}, true, report, at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	view, ok := PlatformView(current, macItems)
	if !ok || view.SchemaVersion != SchemaVersionV3 || len(view.Items) != len(three) {
		t.Fatalf("ok=%v version=%d items=%d", ok, view.SchemaVersion, len(view.Items))
	}
	if err := Validate(view); err != nil {
		t.Fatalf("the view is not a registered document: %v", err)
	}
	if got := itemNamed(t, view, "device.operating-system.version"); got.State != "reported" || got.ReportID == nil || *got.ReportID != report.String() {
		t.Fatalf("the view altered an item: %+v", got)
	}
	for _, item := range view.Items {
		if item.StatusItem == "passcode.is-compliant" || item.StatusItem == "passcode.is-present" {
			t.Fatalf("the view keeps %s", item.StatusItem)
		}
	}
	if len(current.Items) != len(Definitions()) || current.SchemaVersion != CurrentSchemaVersion {
		t.Fatal("the view altered its source document")
	}
	// Nothing to drop returns the document itself.
	if same, ok := PlatformView(current, everyTypedItem()); !ok || !reflect.DeepEqual(same, current) {
		t.Fatalf("a full applicable set changed the document: ok=%v", ok)
	}
	// A subscription that is only part of the registry has no registered
	// version: the caller keeps the whole document.
	if same, ok := PlatformView(current, []string{"passcode.is-compliant", "passcode.is-present"}); ok || !reflect.DeepEqual(same, current) {
		t.Fatalf("a partial subscription produced a view: ok=%v", ok)
	}
	if same, ok := PlatformView(current, nil); ok || !reflect.DeepEqual(same, current) {
		t.Fatalf("an empty subscription produced a view: ok=%v", ok)
	}
}

// BMC-0449: a Mac's subscription names every typed item macOS supports, which
// is the registered presentation version 6. The view keeps each item's value and
// provenance, validates as a registered document, and can be taken back to the
// current document by Upgrade.
func TestMacOSViewIsThePresentationOnlyVersionSix(t *testing.T) {
	var macItems []string
	for _, d := range Definitions() {
		switch d.Name {
		case "passcode.is-compliant", "passcode.is-present", "mdm.is-return-to-service", "mdm.is-shared-ipad":
		default:
			macItems = append(macItems, d.Name)
		}
	}
	at := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	report := uuid.New()
	current, err := Apply(DeviceFacts{}, []ItemValue{
		{Name: "device.identifier.serial-number", Value: json.RawMessage(`"SYNTHETIC-SERIAL"`)},
		{Name: "enhanced-logging.status", Value: json.RawMessage(`"none"`)},
	}, true, report, at, macItems)
	if err != nil {
		t.Fatal(err)
	}
	view, ok := PlatformView(current, macItems)
	if !ok || view.SchemaVersion != SchemaVersionV6 || len(view.Items) != len(macItems) {
		t.Fatalf("ok=%v version=%d items=%d, want version 6 with %d items", ok, view.SchemaVersion, len(view.Items), len(macItems))
	}
	if err := Validate(view); err != nil {
		t.Fatalf("the Mac view is not a registered document: %v", err)
	}
	for _, name := range []string{"device.identifier.serial-number", "enhanced-logging.status"} {
		if got := itemNamed(t, view, name); got.State != "reported" || got.ReportID == nil || *got.ReportID != report.String() {
			t.Fatalf("the view altered %s: %+v", name, got)
		}
	}
	for _, item := range view.Items {
		switch item.StatusItem {
		case "passcode.is-compliant", "passcode.is-present", "mdm.is-return-to-service", "mdm.is-shared-ipad":
			t.Fatalf("the Mac view keeps the iOS-only item %s", item.StatusItem)
		}
	}
	// Consumers that read a presented document take it back through Upgrade: the
	// current document, the view's items untouched, the iOS-only items unreported.
	back, err := Upgrade(view)
	if err != nil || back.SchemaVersion != CurrentSchemaVersion || len(back.Items) != len(Definitions()) {
		t.Fatalf("upgrading the view: %v version=%d items=%d", err, back.SchemaVersion, len(back.Items))
	}
	if got := itemNamed(t, back, "device.identifier.serial-number"); got.State != "reported" || string(got.Value) != `"SYNTHETIC-SERIAL"` || got.ReportID == nil || *got.ReportID != report.String() {
		t.Fatalf("upgrading the view altered an item: %+v", got)
	}
	if got := itemNamed(t, back, "passcode.is-present"); got.State != "unreported" || got.ReportID != nil || string(got.Value) != "null" {
		t.Fatalf("an iOS-only item was manufactured: %+v", got)
	}
	if !reflect.DeepEqual(back, current) {
		t.Fatal("the upgraded view is not the document it was taken from")
	}
}

// Version 6 is frozen: export files persist its bytes. Its items are this
// literal, not whatever the current registry holds, so a later typed item can
// never change it; a later Mac view takes a new version number.
func TestMacOSViewVersionSixIsFrozen(t *testing.T) {
	frozen := []string{
		"device.operating-system.version", "device.operating-system.build-version", "device.operating-system.supplemental.build-version", "device.operating-system.supplemental.extra-version",
		"device.power.battery-health",
		"account.list.caldav", "account.list.carddav", "account.list.exchange", "account.list.google", "account.list.ldap", "account.list.mail.incoming", "account.list.mail.outgoing", "account.list.subscribed-calendar",
		"security.certificate.list", "app.managed.list", "package.list", "security.lockdown-mode", "diskmanagement.filevault.enabled", "mdm.enrollment-type", "mdm.is-awaiting-configuration",
		"softwareupdate.device-id", "softwareupdate.install-state", "softwareupdate.install-reason", "softwareupdate.pending-version", "softwareupdate.failure-reason",
		"services.background-task",
		"device.identifier.serial-number", "device.identifier.udid",
		"device.model.family", "device.model.identifier", "device.model.marketing-name", "device.model.number",
		"device.operating-system.family", "device.operating-system.marketing-name",
		"enhanced-logging.status", "enhanced-logging.timestamp",
	}
	got, err := DefinitionsForVersion(SchemaVersionV6)
	if err != nil || len(got) != len(frozen) {
		t.Fatalf("version 6 has %d items (%v), want the frozen %d", len(got), err, len(frozen))
	}
	for index, d := range got {
		if d.Name != frozen[index] {
			t.Fatalf("version 6 item %d is %s, frozen list has %s", index, d.Name, frozen[index])
		}
	}
}

package statusfacts_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

var (
	macTarget = schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Scope: "system", Platform: "macos", ModelFamily: "Mac"}
	iosTarget = schema.Target{OS: "iOS", OSVersion: "27.0", Channel: "device", Scope: "system", Platform: "ios", ModelFamily: "iPhone"}

	tvTarget     = schema.Target{OS: "tvOS", OSVersion: "27.0", Channel: "device", Scope: "system", Platform: "tvos", ModelFamily: "Apple TV"}
	watchTarget  = schema.Target{OS: "watchOS", OSVersion: "27.0", Channel: "device", Scope: "system", Platform: "watchos", ModelFamily: "Apple Watch"}
	visionTarget = schema.Target{OS: "visionOS", OSVersion: "27.0", Channel: "device", Scope: "system", Platform: "visionos", ModelFamily: "Apple Vision"}
)

// macSubscription is the typed set a Mac enrolment is allowed to store.
func macSubscription() []string { return declarative.StatusItemsForTarget(macTarget) }

// typedSubscription keeps the registry names that have a typed definition: the
// subscription registries also name raw-only paths (migration progress, beta
// enrolment) that statusfacts never types.
func typedSubscription(target schema.Target) []string {
	var names []string
	for _, name := range declarative.StatusItemsForTarget(target) {
		if _, typed := statusfacts.DefinitionFor(name); typed {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func certificateElement(t *testing.T) json.RawMessage {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(410), Subject: pkix.Name{CommonName: "example.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]map[string]any{{"identifier": "certificate-one", "subject-summary": "example.invalid", "is-identity": false, "data": base64.StdEncoding.EncodeToString(der)}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// sampleValue is a valid report value for a typed definition, built from the
// definition's own kind and enumeration rather than listed per item.
func sampleValue(t *testing.T, d statusfacts.Definition) json.RawMessage {
	t.Helper()
	switch d.Kind {
	case "boolean":
		return json.RawMessage(`true`)
	case "string":
		if len(d.Enum) > 0 {
			return json.RawMessage(`"` + d.Enum[0] + `"`)
		}
		return json.RawMessage(`"value"`)
	case "software-update-install-reason":
		return json.RawMessage(`{"reason":["mdm"]}`)
	case "software-update-pending-version":
		return json.RawMessage(`{"os-version":"26","build-version":"B"}`)
	case "software-update-failure-reason":
		return json.RawMessage(`{"count":0}`)
	case "accounts", "apps", "packages":
		return json.RawMessage(`[{"identifier":"element-one"}]`)
	case "certificates":
		return certificateElement(t)
	case "background-tasks":
		return json.RawMessage(`[{"identifier":"task-one","uid":0,"path":"/example","state":"enabled","type":"daemon"}]`)
	}
	t.Fatalf("no sample for kind %q of %s: extend sampleValue", d.Kind, d.Name)
	return nil
}

// Privacy: dropping what a platform does not subscribe to must never drop what
// it does. Every typed item each platform's subscription names is stored when
// that platform reports it, and nothing is counted as dropped.
func TestEveryItemAPlatformSubscribesToIsStillStored(t *testing.T) {
	at := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	for label, target := range map[string]schema.Target{"macOS": macTarget, "iOS": iosTarget, "tvOS": tvTarget, "watchOS": watchTarget, "visionOS": visionTarget} {
		subscribed := typedSubscription(target)
		if len(subscribed) == 0 {
			t.Fatalf("%s subscribes to no typed item", label)
		}
		var items []statusfacts.ItemValue
		for _, name := range subscribed {
			d, _ := statusfacts.DefinitionFor(name)
			items = append(items, statusfacts.ItemValue{Name: name, Value: sampleValue(t, d)})
		}
		if dropped := statusfacts.Disallowed(items, declarative.StatusItemsForTarget(target)); len(dropped) != 0 {
			t.Fatalf("%s: subscribed items counted as dropped: %v", label, dropped)
		}
		document, err := statusfacts.Apply(statusfacts.DeviceFacts{}, items, true, uuid.New(), at, declarative.StatusItemsForTarget(target))
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		stored := map[string]bool{}
		for _, item := range document.Items {
			if item.State == "reported" {
				stored[item.StatusItem] = true
			}
		}
		for _, name := range subscribed {
			if !stored[name] {
				t.Errorf("%s: subscribed item %s was not stored", label, name)
			}
		}
		if len(stored) != len(subscribed) {
			t.Errorf("%s: stored %d typed items, subscribed to %d", label, len(stored), len(subscribed))
		}
	}
}

// The two registries partition the typed registry the way the read relies on:
// a Mac subscribes to every typed item Apple's schema makes available on macOS
// (BMC-0449: everything but the four iOS-only items), and an iPhone to every
// typed item available on iOS. A later typed item no platform subscribes to
// fails here, so a platform view cannot silently drift from the registered
// version it presents.
func TestPlatformSubscriptionsPartitionTheTypedRegistry(t *testing.T) {
	var wantMac []string
	for _, d := range statusfacts.Definitions() {
		switch d.Name {
		case "passcode.is-compliant", "passcode.is-present", "mdm.is-return-to-service", "mdm.is-shared-ipad":
		default:
			wantMac = append(wantMac, d.Name)
		}
	}
	sort.Strings(wantMac)
	if got := typedSubscription(macTarget); !reflect.DeepEqual(got, wantMac) {
		t.Fatalf("Mac typed subscription = %v, want %v", got, wantMac)
	}
	// The Mac view is the registered macOS presentation format: exactly the
	// Mac's typed items, in registry order.
	six, err := statusfacts.DefinitionsForVersion(6)
	if err != nil {
		t.Fatalf("the macOS view format is not registered: %v", err)
	}
	var sixNames []string
	for _, d := range six {
		sixNames = append(sixNames, d.Name)
	}
	sort.Strings(sixNames)
	if !reflect.DeepEqual(sixNames, wantMac) {
		t.Fatalf("version 6 items = %v, want the Mac typed subscription %v", sixNames, wantMac)
	}
	// An iPhone subscribes to every typed item Apple makes available on iOS
	// (BMC-0439): the whole current registry except the three Mac-only items.
	var wantIOS []string
	for _, d := range statusfacts.Definitions() {
		switch d.Name {
		case "package.list", "diskmanagement.filevault.enabled", "services.background-task":
		default:
			wantIOS = append(wantIOS, d.Name)
		}
	}
	sort.Strings(wantIOS)
	if got := typedSubscription(iosTarget); !reflect.DeepEqual(got, wantIOS) {
		t.Fatalf("iOS typed subscription = %v, want %v", got, wantIOS)
	}
	// Every typed item is subscribed by some platform.
	subscribed := map[string]bool{}
	for _, name := range append(typedSubscription(macTarget), typedSubscription(iosTarget)...) {
		subscribed[name] = true
	}
	for _, d := range statusfacts.Definitions() {
		if !subscribed[d.Name] {
			t.Errorf("typed item %s is subscribed by no platform", d.Name)
		}
	}
	// Apple TV, Apple Watch and Apple Vision subscribe to a part of the registry:
	// a read keeps the whole document rather than a partial one.
	for label, target := range map[string]schema.Target{"tvOS": tvTarget, "watchOS": watchTarget, "visionOS": visionTarget} {
		names := typedSubscription(target)
		if len(names) == 0 || len(names) >= len(statusfacts.Definitions()) {
			t.Fatalf("%s typed subscription = %v", label, names)
		}
	}
	for _, target := range []schema.Target{{}, {OS: "iOS", Platform: ""}, {OS: "iOS", Platform: "macos"}, {OS: "tvOS", Platform: ""}, {OS: "tvOS", Platform: "ios"}, {OS: "audioOS", Platform: "audioos"}} {
		if got := declarative.StatusItemsForTarget(target); len(got) != 0 {
			t.Fatalf("target %+v is subscribed to %v", target, got)
		}
	}
	current, err := statusfacts.Apply(statusfacts.DeviceFacts{}, nil, true, uuid.New(), time.Now(), macSubscription())
	if err != nil {
		t.Fatal(err)
	}
	view, ok := statusfacts.PlatformView(current, macSubscription())
	if !ok || view.SchemaVersion != 6 {
		t.Fatalf("the Mac view of the current document: ok=%v version=%d", ok, view.SchemaVersion)
	}
	if _, ok := statusfacts.PlatformView(current, declarative.StatusItemsForTarget(iosTarget)); ok {
		t.Fatal("an iPhone read was reduced to a partial document")
	}
}

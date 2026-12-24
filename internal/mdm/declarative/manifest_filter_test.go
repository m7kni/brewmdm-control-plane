package declarative

import (
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var manifestFilterTarget = schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system"}

func TestProfileRouteManifestWithholdsIncompleteChain(t *testing.T) {
	t.Parallel()
	configuration := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.legacy", Identifier: "com.brewmdm.profile.assignment"}
	activation := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: configuration.Identifier + ".activation"}
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`))
	for _, test := range []struct {
		name         string
		rows         []mdmdb.GetMDMDeclarativeManifestRow
		capabilities ClientCapabilities
		want         int
	}{
		{"complete", []mdmdb.GetMDMDeclarativeManifestRow{configuration, activation}, capabilities, 2},
		{"missing activation", []mdmdb.GetMDMDeclarativeManifestRow{configuration}, capabilities, 0},
		{"missing configuration", []mdmdb.GetMDMDeclarativeManifestRow{activation}, capabilities, 0},
		{"activation capability lost", []mdmdb.GetMDMDeclarativeManifestRow{configuration, activation}, ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.legacy"]}}}`)), 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			rows, err := EligibleManifestRows(test.rows, test.capabilities, manifestFilterTarget)
			if err != nil || len(rows) != test.want {
				t.Fatalf("rows=%#v error=%v, want %d", rows, err, test.want)
			}
		})
	}
}

func TestLatestMacUpdateManifestRequiresBothCapabilities(t *testing.T) {
	t.Parallel()
	config := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.softwareupdate.enforcement.specific"}
	configOnly := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.softwareupdate.enforcement.specific"]}}}`))
	activationOnly := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}`))
	for _, scope := range []string{"server", "laptop", uuid.NewString()} {
		config.Identifier = CohortUpdateSourcePrefix + scope + "." + uuid.NewString()
		activation := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: config.Identifier + ".activation"}
		for _, caps := range []ClientCapabilities{configOnly, activationOnly} {
			rows, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{config, activation}, caps, manifestFilterTarget)
			if err != nil || len(rows) != 0 {
				t.Fatalf("partial Mac update pair for %s: %+v (%v)", scope, rows, err)
			}
		}
	}
	config.Identifier = "com.example.update-latest.server." + uuid.NewString()
	rows, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{config}, configOnly, manifestFilterTarget)
	if err != nil || len(rows) != 1 || rows[0].Identifier != config.Identifier {
		t.Fatalf("ordinary explicit enforcement unexpectedly required an activation: %+v (%v)", rows, err)
	}
}

func TestManifestExcludesDeclarationTypeNotAdvertised(t *testing.T) {
	t.Parallel()
	rows := []mdmdb.GetMDMDeclarativeManifestRow{{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "configuration"}}
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":[]}}}`))
	got, err := EligibleManifestRows(rows, capabilities, manifestFilterTarget)
	if err != nil || len(got) != 0 {
		t.Fatalf("rows=%#v err=%v", got, err)
	}
}
func TestManifestAppliesBothFiltersIndependently(t *testing.T) {
	t.Parallel()
	unsupported := []mdmdb.GetMDMDeclarativeManifestRow{{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.math.settings", Identifier: "math"}}
	advertised := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.math.settings"]}}}`))
	got, err := EligibleManifestRows(unsupported, advertised, manifestFilterTarget)
	if err != nil || len(got) != 0 {
		t.Fatalf("supportedOS refusal rows=%#v err=%v", got, err)
	}
	permittedType := []mdmdb.GetMDMDeclarativeManifestRow{{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "configuration"}}
	got, err = EligibleManifestRows(permittedType, ParseClientCapabilities([]byte(`{}`)), manifestFilterTarget)
	if err != nil || len(got) != 0 {
		t.Fatalf("capability refusal rows=%#v err=%v", got, err)
	}
}

func TestUnreadableCapabilitiesWithholdAndAreDistinguishable(t *testing.T) {
	t.Parallel()
	unreadable := ParseClientCapabilities([]byte(`not-json`))
	never := ParseClientCapabilities([]byte(`{}`))
	if unreadable.Known || unreadable.Readable || never.Known || never.Readable || unreadable.Permits("configuration", "com.apple.configuration.management.test") {
		t.Fatalf("unreadable=%#v never=%#v", unreadable, never)
	}
}
func TestTargetLevelValidationStringsMatchSchemaPackage(t *testing.T) {
	t.Parallel()
	for _, target := range []schema.Target{{}, {OS: "macOS", OSVersion: "bad", Channel: "device", Enrollment: "supervised", Scope: "system"}} {
		if err := schema.Validate(schema.FamilyDeclaration, "com.apple.configuration.management.test", target); !targetLevelValidationFailure(err) {
			t.Fatalf("target=%#v err=%v", target, err)
		}
	}
}
func TestUnknownDeclarationTypeExcludesOneRowButEscalatesWhenItEmptiesTheSet(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test","com.example.unknown"]}}}`))
	known := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "known"}
	unknown := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "configuration", DeclarationType: "com.example.unknown", Identifier: "unknown"}
	got, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{known, unknown}, capabilities, manifestFilterTarget)
	if err != nil || len(got) != 1 || got[0].Identifier != "known" {
		t.Fatalf("rows=%#v err=%v", got, err)
	}
	if _, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{unknown}, capabilities, manifestFilterTarget); err == nil {
		t.Fatal("all-unknown eligible rows must escalate")
	}
}

func TestUnknownDeclarationEscalatesWhenKnownRowsAreCapabilityFiltered(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.example.unknown"]}}}`))
	known := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "known"}
	unknown := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "configuration", DeclarationType: "com.example.unknown", Identifier: "unknown"}
	if _, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{known, unknown}, capabilities, manifestFilterTarget); err == nil {
		t.Fatal("unknown exclusion must escalate when the eligible set is empty")
	}
}

// A row Apple's support rules withhold was judged, so an empty set is a verdict
// and not a missing one, whatever unknown type is assigned beside it.
func TestUnknownDeclarationDoesNotHideASupportVerdict(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed","com.apple.configuration.math.settings","com.example.unknown"]}}}`))
	unknown := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "configuration", DeclarationType: "com.example.unknown", Identifier: "unknown"}
	for name, withheld := range map[string]mdmdb.GetMDMDeclarativeManifestRow{
		// AppConfig starts at macOS 27.0 inside a type that starts at 26.0.
		"key":  {DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.managed", Identifier: "withheld", Payload: []byte(`{"BundleID":"com.example.app","AppConfig":{"DataAssetReference":"com.example.data"}}`)},
		"type": {DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.math.settings", Identifier: "withheld"},
	} {
		for order, rows := range map[string][]mdmdb.GetMDMDeclarativeManifestRow{"unknown last": {withheld, unknown}, "unknown first": {unknown, withheld}} {
			t.Run(name+" "+order, func(t *testing.T) {
				got, err := EligibleManifestRows(rows, capabilities, manifestFilterTarget)
				if err != nil || len(got) != 0 {
					t.Fatalf("rows=%#v err=%v, want an empty verdict", got, err)
				}
			})
		}
	}
}

func TestInteractiveProfileManifestRequiresAssignedAsset(t *testing.T) {
	target := manifestFilterTarget
	target.OSVersion = "27.0"
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy.interactive"],"assets":["com.apple.asset.data"]}}}`))
	const id = "com.brewmdm.profile.assignment.interactive"
	rows := []mdmdb.GetMDMDeclarativeManifestRow{
		{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.legacy.interactive", Identifier: id, Payload: []byte(`{"VisibleName":"Optional settings","ProfileAssetReference":"com.brewmdm.profile.assignment.interactive.asset"}`)},
		{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: id + ".activation"},
		{DeclarationClass: "asset", DeclarationType: "com.apple.asset.data", Identifier: id + ".asset"},
	}
	for _, tc := range []struct {
		rows []mdmdb.GetMDMDeclarativeManifestRow
		want int
	}{{rows, 3}, {rows[:2], 0}, {rows[1:], 0}, {[]mdmdb.GetMDMDeclarativeManifestRow{rows[0], rows[2]}, 0}} {
		got, err := EligibleManifestRows(tc.rows, capabilities, target)
		if err != nil || len(got) != tc.want {
			t.Fatalf("rows=%v want %d: %v", got, tc.want, err)
		}
	}
}

package schema

import "testing"

// Issue #369 (BMC-0239) AC2: each network declaration is authorable from
// macOS 27, and the console's support facts (web/src/features/mdm-configuration/
// schema-facts.ts) flag its profile equivalent from the same catalogue row.
// Apple deprecates the DNS settings, DNS proxy and relay profiles at 27 and
// keeps the web content filter profile; the pinned metadata names no
// successor for any of them, so the builder says so rather than infer one
// (docs/design/mdm-configuration-builder.md, section 5).
func TestNetworkDeclarationsAndTheirProfileEquivalentsCarryAppleDeprecation(t *testing.T) {
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]BuilderTypeSummary{}
	for _, summary := range catalogue.Types {
		rows[summary.PayloadType] = summary
	}
	macOS := func(payloadType string) BuilderSupport {
		t.Helper()
		summary, ok := rows[payloadType]
		if !ok {
			t.Fatalf("%s is not in the builder catalogue", payloadType)
		}
		for _, row := range summary.Support {
			if row.OS == "macOS" {
				return row
			}
		}
		t.Fatalf("%s has no macOS support row", payloadType)
		return BuilderSupport{}
	}
	for _, pair := range []struct {
		declaration, profile, profileDeprecated string
	}{
		{"com.apple.configuration.network.dns-settings", "com.apple.dnsSettings.managed", "27.0"},
		{"com.apple.configuration.network.dns-proxy", "com.apple.dnsProxy.managed", "27.0"},
		{"com.apple.configuration.network.relay", "com.apple.relay.managed", "27.0"},
		{"com.apple.configuration.webcontent-filter.plugin", "com.apple.webcontent-filter", ""},
	} {
		if declaration := macOS(pair.declaration); declaration.Introduced != "27.0" || declaration.Deprecated != "" || declaration.Removed != "" {
			t.Errorf("%s macOS row = %+v, want introduced 27.0 and not deprecated", pair.declaration, declaration)
		}
		if profile := macOS(pair.profile); profile.Deprecated != pair.profileDeprecated || profile.Removed != "" {
			t.Errorf("%s macOS row = %+v, want deprecated %q and not removed", pair.profile, profile, pair.profileDeprecated)
		}
		if rows[pair.profile].Replacement != nil {
			t.Errorf("%s gained a replacement %+v: update section 5 of the builder design", pair.profile, rows[pair.profile].Replacement)
		}
	}
}

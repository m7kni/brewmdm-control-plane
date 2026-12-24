package oidc

import "testing"

func TestEmergencyEntitlementRefusesMalformedClaimSet(t *testing.T) {
	for _, tt := range []struct{ name, payload string }{
		{"unclosed object", `{"fixture_entitlement":false`},
		{"trailing value", `{"fixture_entitlement":false} []`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := evaluateEmergencyEntitlement([]byte(tt.payload), "fixture_entitlement", nil); got != entitlementAmbiguous {
				t.Fatalf("malformed claim set verdict = %d, want ambiguous", got)
			}
		})
	}
}

func TestEmergencyEntitlementMatchesOnlyTheConfiguredExactValue(t *testing.T) {
	exact := "FixtureValue"
	empty := ""
	spaced := " FixtureValue "
	replacement := "\uFFFD"
	for _, tt := range []struct {
		name, payload string
		exact         *string
		want          entitlementVerdict
	}{
		{"boolean without value", `{"fixture_entitlement":true}`, nil, entitlementGranted},
		{"boolean with value", `{"fixture_entitlement":true}`, &exact, entitlementGranted},
		{"false stays a verified negative", `{"fixture_entitlement":false}`, &exact, entitlementAbsent},
		{"missing stays a verified negative", `{}`, &exact, entitlementAbsent},
		{"string without value", `{"fixture_entitlement":"FixtureValue"}`, nil, entitlementAmbiguous},
		{"list without value", `{"fixture_entitlement":["FixtureValue"]}`, nil, entitlementAmbiguous},
		{"exact string", `{"fixture_entitlement":"FixtureValue"}`, &exact, entitlementGranted},
		{"exact singleton", `{"fixture_entitlement":["FixtureValue"]}`, &exact, entitlementGranted},
		{"equivalent JSON escape", `{"fixture_entitlement":["\u0046ixtureValue"]}`, &exact, entitlementGranted},
		{"case variant", `{"fixture_entitlement":"fixturevalue"}`, &exact, entitlementAmbiguous},
		{"surrounding spaces do not match", `{"fixture_entitlement":" FixtureValue "}`, &exact, entitlementAmbiguous},
		{"configured spaces are literal", `{"fixture_entitlement":" FixtureValue "}`, &spaced, entitlementGranted},
		{"different singleton value", `{"fixture_entitlement":["other"]}`, &exact, entitlementAmbiguous},
		{"empty list", `{"fixture_entitlement":[]}`, &exact, entitlementAmbiguous},
		{"longer list", `{"fixture_entitlement":["FixtureValue","other"]}`, &exact, entitlementAmbiguous},
		{"duplicate list entries", `{"fixture_entitlement":["FixtureValue","FixtureValue"]}`, &exact, entitlementAmbiguous},
		{"case alias shadows nothing", `{"Fixture_entitlement":["FixtureValue"]}`, &exact, entitlementAmbiguous},
		{"exact name with case alias", `{"fixture_entitlement":"FixtureValue","Fixture_entitlement":false}`, &exact, entitlementAmbiguous},
		{"duplicate member", `{"fixture_entitlement":"FixtureValue","fixture_entitlement":"FixtureValue"}`, &exact, entitlementAmbiguous},
		{"other claim ignored", `{"fixture_other":["FixtureValue"]}`, &exact, entitlementAbsent},
		{"nested claim ignored", `{"fixture_other":{"fixture_entitlement":"FixtureValue"}}`, &exact, entitlementAbsent},
		{"number", `{"fixture_entitlement":1}`, &exact, entitlementAmbiguous},
		{"object", `{"fixture_entitlement":{"fixture_other":"FixtureValue"}}`, &exact, entitlementAmbiguous},
		{"boolean item", `{"fixture_entitlement":[true]}`, &exact, entitlementAmbiguous},
		{"explicit empty string", `{"fixture_entitlement":""}`, &empty, entitlementGranted},
		{"explicit empty singleton string", `{"fixture_entitlement":[""]}`, &empty, entitlementGranted},
		{"null is not an empty string", `{"fixture_entitlement":null}`, &empty, entitlementAmbiguous},
		{"null item is not an empty string", `{"fixture_entitlement":[null]}`, &empty, entitlementAmbiguous},
		{"invalid Unicode string", `{"fixture_entitlement":"\ud800"}`, &replacement, entitlementAmbiguous},
		{"invalid Unicode item", `{"fixture_entitlement":["\ud800"]}`, &replacement, entitlementAmbiguous},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := evaluateEmergencyEntitlement([]byte(tt.payload), "fixture_entitlement", tt.exact); got != tt.want {
				t.Fatalf("emergency claim verdict = %d, want %d", got, tt.want)
			}
		})
	}
}

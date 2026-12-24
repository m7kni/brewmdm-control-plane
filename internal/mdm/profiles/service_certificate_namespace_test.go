package profiles

import (
	"strings"
	"testing"
)

// A patcher payload is reserved even under a different parent identifier.
// Shared validation still accepts the patcher's own output.
func TestPatcherPayloadIdentifiersAreReservedFromProfileRoutes(t *testing.T) {
	validator, err := NewValidator(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	for identifier, reserved := range map[string]bool{
		"com.example.payload":                                 false,
		"com.brewmdm.service-cert.lab-network.scep":           false,
		"com.brewmdm.third-party-patcher.preferences.payload": true,
	} {
		raw := []byte(strings.Replace(validProfileXML(), "com.example.payload", identifier, 1))
		if _, err := validator.ValidateForLayer(raw); (err != nil) != reserved {
			t.Errorf("layer route with payload %s = %v", identifier, err)
		}
		profile, err := validator.Validate(raw, fixtureTarget())
		if err != nil || profile.patcherPayload != reserved {
			t.Errorf("direct route with payload %s: reserved %v, %v", identifier, profile.patcherPayload, err)
		}
	}
}

func TestProfileIdentifierFencesDistinguishAuthoringAndWithdrawal(t *testing.T) {
	for _, tc := range []struct {
		identifier                             string
		authoring, assigned, unassignedRemoval bool
	}{
		{"com.brewmdm.third-party-patcher.preferences", true, false, true},
		{"com.brewmdm.service-cert.lab-network", true, true, true},
		{"com.brewmdm.layer.example", true, true, true},
		{"app.brewmdm.enrollment", true, true, true},
		{"app.brewmdm.enrollment.other", true, true, false},
		{"app.brewmdm.agent-trust", true, true, true},
		{"App.BrewMDM.Agent-Trust", true, true, true},
		{"com.example.profile", false, false, false},
	} {
		if got := reservedDirectProfileIdentifier(tc.identifier); got != tc.authoring {
			t.Errorf("authoring reservation for %s = %v, want %v", tc.identifier, got, tc.authoring)
		}
		if got := reservedAssignedProfileWithdrawalIdentifier(tc.identifier); got != tc.assigned {
			t.Errorf("direct withdrawal reservation for %s = %v, want %v", tc.identifier, got, tc.assigned)
		}
		if got := reservedUnassignedProfileRemovalIdentifier(tc.identifier); got != tc.unassignedRemoval {
			t.Errorf("unassigned removal reservation for %s = %v, want %v", tc.identifier, got, tc.unassignedRemoval)
		}
	}
}

// The external SCEP service-certificate producer owns the
// com.brewmdm.service-cert. namespace. No uploaded, layered or withdrawn
// profile may claim it, and SCEP stays refused on every general route, so the
// enrolment identity and service identities cannot be confused through the
// profile routes.
func TestServiceCertificateNamespaceIsReservedFromProfileRoutes(t *testing.T) {
	if !reservedDirectProfileIdentifier("com.brewmdm.service-cert.lab-network") {
		t.Fatal("direct profile route accepts the service-certificate namespace")
	}
	validator, err := NewValidator(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(strings.Replace(validProfileXML(), "com.example.profile", "com.brewmdm.service-cert.lab-network", 1))
	if _, err := validator.ValidateForLayer(raw); err == nil {
		t.Fatal("layer route accepts the service-certificate namespace")
	}
	// The Third-Party-Patcher identifiers are stable and one carries a privacy
	// permission, so the same refusal covers its namespace (#1706).
	if !reservedDirectProfileIdentifier("com.brewmdm.third-party-patcher.preferences") {
		t.Fatal("direct profile route accepts the Third-Party-Patcher namespace")
	}
	raw = []byte(strings.Replace(validProfileXML(), "com.example.profile", "com.brewmdm.third-party-patcher.preferences", 1))
	if _, err := validator.ValidateForLayer(raw); err == nil {
		t.Fatal("layer route accepts the Third-Party-Patcher namespace")
	}
	if !reservedEnrolmentPayloadType("com.apple.security.scep") {
		t.Fatal("SCEP payloads are no longer refused on the profile routes")
	}
}

func TestPatcherPreferenceDomainsAreReservedFromLayers(t *testing.T) {
	validator, err := NewValidator(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"xyz.techitout.appAutoPatch", "xyz.techitout.appAutoPatch.labels.finance"} {
		for _, wrapped := range []bool{false, true} {
			payload := domain
			settings := "<key>RequiredLabels</key><array><string>example</string></array>"
			if wrapped {
				payload = "com.apple.ManagedClient.preferences"
				settings = "<key>PayloadContent</key><dict><key>" + domain + "</key><dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict>" + settings + "</dict></dict></array></dict></dict>"
			}
			raw := strings.Replace(validProfileXML(), "com.apple.TCC.configuration-profile-policy", payload, 1)
			raw = raw[:strings.Index(raw, "<key>Services</key>")] + settings + "</dict></array></dict></plist>"
			if _, err := validator.ValidateForLayer([]byte(raw)); err == nil {
				t.Errorf("accepted %s via %s", domain, payload)
			}
			if profile, err := validator.Validate([]byte(raw), fixtureTarget()); err == nil && !profile.patcherPayload {
				t.Errorf("direct upload accepted %s via %s", domain, payload)
			}
		}
	}
}

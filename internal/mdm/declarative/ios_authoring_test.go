package declarative

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Every payload here goes through the real validateSave, so the per-key iOS
// floor, supervision and enrolment gates come from the generated support
// table. Payload shapes are constructed from the pinned Apple declaration
// schemas; no device recording is involved.
func iosAuthoringTarget(version, enrollment string) schema.Target {
	return schema.Target{OS: "iOS", OSVersion: version, Channel: "device", Enrollment: enrollment, Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true, Supervised: enrollment == "supervised"}
}

func TestIOSDeclarationAuthoring(t *testing.T) {
	t.Parallel()
	const (
		codePolicy = "com.apple.configuration.passcode.settings"
		appPolicy  = "com.apple.configuration.app.settings"
		watch      = "com.apple.configuration.watch.enrollment"
		audio      = "com.apple.configuration.audio-accessory.settings"
		alwaysOn   = "com.apple.configuration.network.vpn.always-on"
	)
	for _, test := range []struct {
		name, declaration, payload, version, enrollment string
		accepted                                        bool
	}{
		// AC1: passcode.
		{"passcode on a supervised phone", codePolicy, `{"RequirePasscode":true,"MinimumLength":6,"MaximumFailedAttempts":8,"MaximumInactivityInMinutes":5}`, "27.0", "supervised", true},
		{"passcode on an unsupervised phone", codePolicy, `{"RequirePasscode":true,"MinimumLength":6}`, "27.0", "device", true},
		{"passcode on User Enrollment", codePolicy, `{"RequirePasscode":true,"MinimumLength":6}`, "27.0", "user", true},
		{"passcode key introduced at 16.2 refused below it", codePolicy, `{"RequireAlphanumericPasscode":true}`, "16.0", "supervised", false},
		{"passcode key introduced at 16.2 accepted from it", codePolicy, `{"RequireAlphanumericPasscode":true}`, "16.2", "supervised", true},
		{"passcode key with no iOS support", codePolicy, `{"FailedAttemptsResetInMinutes":30}`, "27.0", "supervised", false},
		{"passcode key outside the schema", codePolicy, `{"MinimumLenght":6}`, "27.0", "supervised", false},
		// AC1: app launch policy and privacy defaults (iOS 27, supervised).
		{"allowed apps", appPolicy, `{"Allowed":{"AllowedApps":["com.example.allowed"]}}`, "27.0", "supervised", true},
		{"denied apps", appPolicy, `{"Allowed":{"DeniedApps":["com.example.denied"]}}`, "27.0", "supervised", true},
		{"privacy defaults", appPolicy, `{"Privacy":{"PermissionDefaults":{"com.example.app":{"OrganizationJustification":"Needed for scanning","Camera":"Allow","Location":"WhileUsing"}}}}`, "27.0", "supervised", true},
		{"app policy on an unsupervised phone", appPolicy, `{"Allowed":{"DeniedApps":["com.example.denied"]}}`, "27.0", "device", false},
		{"app policy on User Enrollment", appPolicy, `{"Allowed":{"DeniedApps":["com.example.denied"]}}`, "27.0", "user", false},
		{"app policy below iOS 27", appPolicy, `{"Allowed":{"DeniedApps":["com.example.denied"]}}`, "26.4", "supervised", false},
		{"macOS binary rules refused on iOS", appPolicy, `{"Allowed":{"DeniedBinaries":[{"TeamID":"EXAMPLE"}]}}`, "27.0", "supervised", false},
		{"macOS managed-app toggle refused on iOS", appPolicy, `{"Allowed":{"AlwaysAllowManagedApps":true}}`, "27.0", "supervised", false},
		{"macOS-only privacy permission refused on iOS", appPolicy, `{"Privacy":{"PermissionDefaults":{"com.example.app":{"OrganizationJustification":"x","Accessibility":"Allow"}}}}`, "27.0", "supervised", false},
		{"app rule without an identifier", appPolicy, `{"Allowed":{"DeniedApps":[{}]}}`, "27.0", "supervised", false},
		{"privacy default without a justification", appPolicy, `{"Privacy":{"PermissionDefaults":{"com.example.app":{"Camera":"Allow"}}}}`, "27.0", "supervised", false},
		// AC3: watch, audio accessory, always-on VPN.
		{"watch enrolment on a supervised phone", watch, `{"EnrollmentProfileURL":"https://enrol.example.test/watch"}`, "17.0", "supervised", true},
		{"watch enrolment below iOS 17", watch, `{"EnrollmentProfileURL":"https://enrol.example.test/watch"}`, "16.7", "supervised", false},
		{"watch enrolment on an unsupervised phone", watch, `{"EnrollmentProfileURL":"https://enrol.example.test/watch"}`, "27.0", "device", false},
		{"audio accessory pairing policy", audio, `{"TemporaryPairing":{"Disabled":false,"Configuration":{"UnpairingTime":{"Policy":"Hour","Hour":4}}}}`, "26.0", "supervised", true},
		{"audio accessory below iOS 26", audio, `{"TemporaryPairing":{"Disabled":true}}`, "25.6", "supervised", false},
		{"audio accessory on an unsupervised phone", audio, `{"TemporaryPairing":{"Disabled":true}}`, "27.0", "device", false},
		{"always-on VPN on a supervised phone", alwaysOn, `{"VisibleName":"Corporate","UIToggleEnabled":false,"AllowCaptiveWebSheet":true,"TunnelConfigurations":[{"ProtocolType":"IKEv2","IKEV2":{"HostName":"vpn.example.test","LocalIdentifier":"phone","RemoteIdentifier":"gateway","Authentication":{"Method":"None"}}}]}`, "27.0", "supervised", true},
		{"always-on VPN on an unsupervised phone", alwaysOn, `{"VisibleName":"Corporate","TunnelConfigurations":[{"ProtocolType":"IKEv2","IKEV2":{"HostName":"vpn.example.test","LocalIdentifier":"phone","RemoteIdentifier":"gateway","Authentication":{"Method":"None"}}}]}`, "27.0", "device", true},
		{"always-on VPN refused on User Enrollment", alwaysOn, `{"VisibleName":"Corporate"}`, "27.0", "user", false},
		{"always-on VPN below iOS 27", alwaysOn, `{"VisibleName":"Corporate"}`, "26.4", "supervised", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload, err := decodeDeclarationPayload([]byte(test.payload))
			if err != nil {
				t.Fatal(err)
			}
			err = validateSave("configuration", test.declaration, "com.example.ios", payload, iosAuthoringTarget(test.version, test.enrollment), false)
			if test.accepted && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !test.accepted && !errors.Is(err, errDeclarationValidation) {
				t.Fatalf("error = %v, want a declaration validation refusal", err)
			}
		})
	}
}

// A supervised-only declaration is refused with a supervision-specific error,
// so the operator can tell it from an OS floor: ErrSupervisionRequired for a
// phone known to be unsupervised, ErrKnownSupervisionRequired when the state is
// unknown (which the save route maps to its own status).
func TestIOSSupervisedOnlyDeclarationNamesSupervision(t *testing.T) {
	t.Parallel()
	payload, err := decodeDeclarationPayload([]byte(`{"Allowed":{"DeniedApps":["com.example.denied"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	unsupervised := iosAuthoringTarget("27.0", "device")
	if err := validateSave("configuration", "com.apple.configuration.app.settings", "com.example.ios", payload, unsupervised, false); !errors.Is(err, schema.ErrSupervisionRequired) || errors.Is(err, schema.ErrKnownSupervisionRequired) {
		t.Fatalf("unsupervised refusal = %v, want ErrSupervisionRequired", err)
	}
	unknown := unsupervised
	unknown.SupervisionKnown = false
	if err := validateSave("configuration", "com.apple.configuration.app.settings", "com.example.ios", payload, unknown, false); !errors.Is(err, schema.ErrKnownSupervisionRequired) {
		t.Fatalf("unknown supervision refusal = %v, want ErrKnownSupervisionRequired", err)
	}
}

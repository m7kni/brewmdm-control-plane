package profiles

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// vendorPrivacyProfile is the shape a vendor publishes for its privacy
// permissions: PayloadEnabled beside the profile keys and beside the payload
// keys, two bundles for one service and a requirement with an inner comment.
// The two arguments replace those PayloadEnabled values.
func vendorPrivacyProfile(topLevel, payload string) []byte {
	entry := func(bundle string) string {
		return `<dict><key>Allowed</key><true/><key>CodeRequirement</key><string>identifier "` + bundle + `" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and (certificate leaf[subject.OU] = "EXAMPLE001" or certificate leaf[subject.OU] = "EXAMPLE002")</string><key>Identifier</key><string>` + bundle + `</string><key>IdentifierType</key><string>bundleID</string><key>StaticCode</key><false/></dict>`
	}
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>
<key>PayloadContent</key><array><dict>
<key>PayloadDescription</key><string>Example privacy permissions</string>
<key>PayloadDisplayName</key><string>Example privacy permissions</string>
<key>PayloadEnabled</key>` + payload + `
<key>PayloadIdentifier</key><string>com.example.vendor.tcc.policy</string>
<key>PayloadOrganization</key><string>Example</string>
<key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string>
<key>PayloadUUID</key><string>bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb</string>
<key>PayloadVersion</key><integer>1</integer>
<key>Services</key><dict>
<key>SystemPolicyAppBundles</key><array>` + entry("com.example.vendor") + entry("com.example.vendor.helper") + `</array>
<key>SystemPolicyAllFiles</key><array>` + entry("com.example.vendor") + `</array>
</dict></dict></array>
<key>PayloadDescription</key><string>Example privacy permissions</string>
<key>PayloadDisplayName</key><string>Example privacy permissions</string>
<key>PayloadEnabled</key>` + topLevel + `
<key>PayloadIdentifier</key><string>com.example.vendor.tcc</string>
<key>PayloadOrganization</key><string>Example</string>
<key>PayloadRemovalDisallowed</key><true/>
<key>PayloadScope</key><string>System</string>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadUUID</key><string>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</string>
<key>PayloadVersion</key><integer>1</integer>
</dict></plist>`)
}

func supervisedMacTarget() schema.Target {
	return schema.Target{OS: "macOS", OSVersion: "26.4", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
}

// Vendor profiles carry PayloadEnabled as an envelope key, so a true value is
// not an unknown setting of the payload.
func TestUploadAcceptsTheVendorPayloadEnabledEnvelopeKey(t *testing.T) {
	validator := fixtureValidator(t)
	raw := vendorPrivacyProfile("<true/>", "<true/>")
	if err := validateRawUpload(validator, raw); err != nil {
		t.Fatalf("raw upload: %v", err)
	}
	if _, err := validator.ValidateForLayer(raw); err != nil {
		t.Fatalf("layer: %v", err)
	}
	if _, err := validator.Validate(raw, supervisedMacTarget()); err != nil {
		t.Fatalf("target: %v", err)
	}
	if entries, err := DecodeLayerPPPC(raw); err != nil || len(entries) != 3 {
		t.Fatalf("privacy settings = %d, %v; want 3", len(entries), err)
	}
}

// Apple documents no effect for a PayloadEnabled that is not true, so an author
// who meant to switch a payload off would still send it. The upload names the
// key instead, wherever it sits.
func TestUploadRefusesAPayloadEnabledThatIsNotTrue(t *testing.T) {
	validator := fixtureValidator(t)
	thirdParty := func(value string) []byte {
		raw := strings.Replace(string(vendorPrivacyProfile("<true/>", value)), "com.apple.TCC.configuration-profile-policy", "com.example.vendor", 1)
		start, end := strings.Index(raw, "<key>Services</key>"), strings.Index(raw, "</dict></dict></array>")
		return []byte(raw[:start] + "<key>Mode</key><string>example</string>" + raw[end+len("</dict>"):])
	}
	if err := validateRawUpload(validator, thirdParty("<true/>")); err != nil {
		t.Fatalf("third-party control: %v", err)
	}
	for _, value := range []string{"<false/>", "<string>true</string>", "<integer>1</integer>"} {
		for name, raw := range map[string][]byte{
			"profile":             vendorPrivacyProfile(value, "<true/>"),
			"payload":             vendorPrivacyProfile("<true/>", value),
			"third-party payload": thirdParty(value),
		} {
			if err := validateRawUpload(validator, raw); !errors.Is(err, ErrInvalidProfile) || !strings.Contains(err.Error(), "PayloadEnabled") {
				t.Errorf("%s with %s = %v, want a refusal that names PayloadEnabled", name, value, err)
			}
		}
	}
	// A profile stored before this rule must still validate, so that it can be
	// reconciled and withdrawn.
	for name, raw := range map[string][]byte{"profile": vendorPrivacyProfile("<false/>", "<true/>"), "third-party payload": thirdParty("<false/>")} {
		if _, err := validator.Validate(raw, supervisedMacTarget()); err != nil {
			t.Errorf("stored %s = %v", name, err)
		}
	}
	// An Apple payload with this value was never valid for a target.
	if _, err := validator.Validate(vendorPrivacyProfile("<true/>", "<false/>"), supervisedMacTarget()); !errors.Is(err, ErrInvalidProfile) || !strings.Contains(err.Error(), "PayloadEnabled") {
		t.Errorf("Apple payload for a target = %v, want a refusal that names PayloadEnabled", err)
	}
}

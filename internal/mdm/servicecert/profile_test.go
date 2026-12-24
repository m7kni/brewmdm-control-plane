package servicecert

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

const testChallenge = "CANARY-CHALLENGE-9d41c2"

func testLimits(t *testing.T) adminapi.ServiceCertificateLimits {
	t.Helper()
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

func testSettings() Settings {
	return Settings{
		DisplayName: "Lab network identity",
		IssuerOwner: "Example Lab PKI",
		CAURL:       "https://ca.example.test/scep",
		Subject:     []SubjectAttribute{{Type: "CN", Value: "mac-{{serial_number}}"}, {Type: "O", Value: "Example Lab"}},
		SubjectAltName: SubjectAltName{
			DNSName:                   "{{enrolment_id}}.devices.example.test",
			UniformResourceIdentifier: "urn:uuid:{{hardware_udid}}",
		},
		KeySize: 2048, KeyUsage: 5, ValidityDays: 365, RenewalWindowDays: 30,
		WiFi: &WiFi{SSID: "ExampleLab", AutoJoin: true},
		VPN:  &VPN{Name: "Lab VPN", RemoteAddress: "vpn.example.test", RemoteIdentifier: "vpn.example.test", LocalIdentifier: "{{serial_number}}"},
	}
}

func testDevice() DeviceFacts {
	return DeviceFacts{EnrolmentID: "33333333-3333-4333-8333-333333333333", SerialNumber: "SERIALFIXTURE1", HardwareUDID: "00000000-0000-0000-0000-00000000F1F1"}
}

type renderedProfile struct {
	PayloadIdentifier string           `plist:"PayloadIdentifier"`
	PayloadUUID       string           `plist:"PayloadUUID"`
	PayloadContent    []map[string]any `plist:"PayloadContent"`
}

func render(t *testing.T, settings Settings, delivery uuid.UUID) renderedProfile {
	t.Helper()
	raw, err := RenderProfile(RenderInput{Slug: "lab-network", Settings: settings, Challenge: []byte(testChallenge), Device: testDevice(), DeliveryID: delivery, Target: MacDeviceTarget("15.0")})
	if err != nil {
		t.Fatal(err)
	}
	var profile renderedProfile
	if err := plist.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	return profile
}

// The identity and every payload that uses it travel in one profile: Apple
// resolves PayloadCertificateUUID only inside the same profile. The SCEP
// payload comes first and each dependant names its PayloadUUID.
func TestProfileCarriesTheIdentityBeforeItsDependantsInOneProfile(t *testing.T) {
	profile := render(t, testSettings(), uuid.MustParse("44444444-4444-4444-8444-444444444444"))
	if profile.PayloadIdentifier != "com.brewmdm.service-cert.lab-network" || len(profile.PayloadContent) != 3 {
		t.Fatalf("profile = %+v", profile)
	}
	types := []string{}
	for _, payload := range profile.PayloadContent {
		types = append(types, payload["PayloadType"].(string))
	}
	if strings.Join(types, ",") != "com.apple.security.scep,com.apple.wifi.managed,com.apple.vpn.managed" {
		t.Fatalf("payload order = %v", types)
	}
	scepUUID := profile.PayloadContent[0]["PayloadUUID"].(string)
	if profile.PayloadContent[1]["PayloadCertificateUUID"] != scepUUID {
		t.Fatal("Wi-Fi does not reference the identity in the same profile")
	}
	eap := profile.PayloadContent[1]["EAPClientConfiguration"].(map[string]any)
	if types := eap["AcceptEAPTypes"].([]any); len(types) != 1 || types[0] != uint64(13) {
		t.Fatalf("EAP types = %#v", eap["AcceptEAPTypes"])
	}
	ikev2 := profile.PayloadContent[2]["IKEv2"].(map[string]any)
	if ikev2["PayloadCertificateUUID"] != scepUUID || ikev2["AuthenticationMethod"] != "Certificate" || ikev2["LocalIdentifier"] != "SERIALFIXTURE1" {
		t.Fatalf("IKEv2 = %#v", ikev2)
	}
	content := profile.PayloadContent[0]["PayloadContent"].(map[string]any)
	if content["Challenge"] != testChallenge || content["KeyIsExtractable"] != false || content["Keysize"] != uint64(2048) {
		t.Fatalf("SCEP content = %#v", content)
	}
	if content["URL"] == "" || strings.Contains(content["URL"].(string), "/mdm/v1/scep") {
		t.Fatal("SCEP payload points at the enrolment issuer")
	}
	subject := content["Subject"].([]any)
	if first := subject[0].([]any)[0].([]any); first[0] != "CN" || first[1] != "mac-SERIALFIXTURE1" {
		t.Fatalf("subject = %#v", subject)
	}
}

// A renewal is a new delivery: same PayloadIdentifier (in-place replacement),
// fresh payload UUIDs, and the dependants still reference the new identity.
func TestRenewalKeepsTheIdentifierAndRefreshesPayloadUUIDs(t *testing.T) {
	first := render(t, testSettings(), uuid.MustParse("44444444-4444-4444-8444-444444444444"))
	renewal := render(t, testSettings(), uuid.MustParse("55555555-5555-4555-8555-555555555555"))
	if first.PayloadIdentifier != renewal.PayloadIdentifier || first.PayloadUUID == renewal.PayloadUUID {
		t.Fatal("renewal is not an in-place replacement")
	}
	for index := range first.PayloadContent {
		if first.PayloadContent[index]["PayloadIdentifier"] != renewal.PayloadContent[index]["PayloadIdentifier"] ||
			first.PayloadContent[index]["PayloadUUID"] == renewal.PayloadContent[index]["PayloadUUID"] {
			t.Fatalf("payload %d identity did not follow the renewal", index)
		}
	}
	if renewal.PayloadContent[1]["PayloadCertificateUUID"] != renewal.PayloadContent[0]["PayloadUUID"] {
		t.Fatal("renewed Wi-Fi references a stale identity")
	}
}

func TestRenderRefusesAMissingDeviceValueOrChallenge(t *testing.T) {
	device := testDevice()
	device.SerialNumber = ""
	if _, err := RenderProfile(RenderInput{Slug: "lab-network", Settings: testSettings(), Challenge: []byte(testChallenge), Device: device, DeliveryID: uuid.New(), Target: MacDeviceTarget("")}); err == nil {
		t.Fatal("unresolved template rendered")
	}
	if _, err := RenderProfile(RenderInput{Slug: "lab-network", Settings: testSettings(), Device: testDevice(), DeliveryID: uuid.New(), Target: MacDeviceTarget("")}); err == nil {
		t.Fatal("profile rendered without a challenge")
	}
}

func TestValidateRefusesUnsafeConfiguration(t *testing.T) {
	limits := testLimits(t)
	origin := "https://mdm.example.test"
	if err := Validate(testSettings(), limits, origin); err != nil {
		t.Fatal(err)
	}
	mutate := func(change func(*Settings)) Settings {
		settings := testSettings()
		change(&settings)
		return settings
	}
	for name, settings := range map[string]Settings{
		"enrolment issuer path": mutate(func(s *Settings) { s.CAURL = "https://ca.example.test/mdm/v1/scep" }),
		"instance host":         mutate(func(s *Settings) { s.CAURL = "https://mdm.example.test/scep" }),
		"credentials in url":    mutate(func(s *Settings) { s.CAURL = "https://user:secret@ca.example.test/scep" }),
		"query":                 mutate(func(s *Settings) { s.CAURL = "https://ca.example.test/scep?challenge=x" }),
		"scheme":                mutate(func(s *Settings) { s.CAURL = "ldap://ca.example.test/scep" }),
		"unknown variable":      mutate(func(s *Settings) { s.Subject[0].Value = "{{user_name}}" }),
		"stray brace":           mutate(func(s *Settings) { s.Subject[0].Value = "x}" }),
		"subject type":          mutate(func(s *Settings) { s.Subject[0].Type = "SN" }),
		"no subject":            mutate(func(s *Settings) { s.Subject = nil }),
		"key size":              mutate(func(s *Settings) { s.KeySize = 1024 }),
		"key usage":             mutate(func(s *Settings) { s.KeyUsage = 2 }),
		"window not inside":     mutate(func(s *Settings) { s.RenewalWindowDays = 365 }),
		"window zero":           mutate(func(s *Settings) { s.RenewalWindowDays = 0 }),
		"validity over limit":   mutate(func(s *Settings) { s.ValidityDays = int64(limits.ValidityDaysMaximum) + 1 }),     // #nosec G115 -- the limits reader bounds every value below MaxInt32.
		"ssid too long":         mutate(func(s *Settings) { s.WiFi.SSID = strings.Repeat("s", int(limits.SSIDBytes)+1) }), // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		"sole route no wifi":    mutate(func(s *Settings) { s.WiFi = nil; s.SoleManagementRoute = true }),
		"control character":     mutate(func(s *Settings) { s.DisplayName = "a\x00b" }),
		"no issuer owner":       mutate(func(s *Settings) { s.IssuerOwner = "" }),
		"issuer owner template": mutate(func(s *Settings) { s.IssuerOwner = "{{serial_number}}" }),
	} {
		if err := Validate(settings, limits, origin); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInputNeedsAChallengeFirstAndAnAcknowledgedRecoveryBoundary(t *testing.T) {
	limits := testLimits(t)
	input := Input{Settings: testSettings()}
	earlier := testSettings()
	if ValidateInput(input, nil, limits, "") == nil {
		t.Fatal("first revision without a challenge accepted")
	}
	if ValidateInput(input, &earlier, limits, "") != nil {
		t.Fatal("later revision keeping its challenge refused")
	}
	input.Challenge = bytes.Repeat([]byte("c"), int(limits.ChallengeBytes)+1) // #nosec G115 -- bounded below MaxInt32 by the limits reader.
	if ValidateInput(input, &earlier, limits, "") == nil {
		t.Fatal("oversized challenge accepted")
	}
	input.Challenge = []byte(testChallenge)
	input.SoleManagementRoute = true
	if ValidateInput(input, nil, limits, "") == nil {
		t.Fatal("sole management route accepted without acknowledging the recovery boundary")
	}
	input.RecoveryBoundaryAcknowledged = true
	if ValidateInput(input, nil, limits, "") != nil || input.RecoveryBoundary() != RecoveryBoundarySoleManagementRoute {
		t.Fatal("acknowledged recovery boundary refused")
	}
}

// Leaving a declared sole-management-route boundary (dropping the
// Wi-Fi, changing the SSID or clearing the declaration) needs a fresh
// acknowledgement even though the new revision declares nothing.
func TestLeavingTheRecoveryBoundaryNeedsAFreshAcknowledgement(t *testing.T) {
	limits := testLimits(t)
	sole := testSettings()
	sole.SoleManagementRoute = true
	for name, change := range map[string]func(*Settings){
		"drops wifi":   func(s *Settings) { s.WiFi = nil; s.SoleManagementRoute = false },
		"changes ssid": func(s *Settings) { s.WiFi = &WiFi{SSID: "OtherLab", AutoJoin: true} },
		"clears flag":  func(s *Settings) { s.SoleManagementRoute = false },
	} {
		next := testSettings()
		next.SoleManagementRoute = true
		change(&next)
		if !LeavesRecoveryBoundary(&sole, next) {
			t.Errorf("%s: not seen as leaving the boundary", name)
		}
		input := Input{Settings: next}
		if err := ValidateInput(input, &sole, limits, ""); !errors.Is(err, ErrAcknowledgementRequired) {
			t.Errorf("%s: saved without acknowledgement: %v", name, err)
		}
		input.RecoveryBoundaryAcknowledged = true
		if err := ValidateInput(input, &sole, limits, ""); err != nil {
			t.Errorf("%s: acknowledged change refused: %v", name, err)
		}
	}
	unchanged := testSettings()
	unchanged.SoleManagementRoute = true
	unchanged.DisplayName = "Renamed"
	if LeavesRecoveryBoundary(&sole, unchanged) {
		t.Fatal("a rename leaves the boundary")
	}
	plain := testSettings()
	if LeavesRecoveryBoundary(&plain, Settings{}) || AcknowledgementRequired(&plain, plain) {
		t.Fatal("a configuration without the boundary needs acknowledgement")
	}
}

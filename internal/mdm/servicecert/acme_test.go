package servicecert

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func acmeSettings() Settings {
	settings := testSettings()
	settings.Issuer = IssuerACME
	settings.CAURL = "https://acme.example.test/directory"
	settings.KeySize = 256
	settings.KeyUsage = 1
	settings.ACME = &ACME{KeyType: ACMEKeyTypeEC, HardwareBound: true, Attest: true, ExtendedKeyUsage: []string{"1.3.6.1.5.5.7.3.2"}}
	return settings
}

// #1599 AC1, AC2, AC5: an ACME configuration saves with Apple's rules
// enforced: a hardware-bound key is ECSECPrimeRandom 256 or 384, attestation
// needs a hardware-bound key, an RSA key is a multiple of 8 inside the limits
// file's bounds, and the directory URL is https.
func TestACMEValidationFollowsApplesRules(t *testing.T) {
	limits := testLimits(t)
	origin := "https://mdm.example.test"
	rsaMinimum := int64(limits.ACMERSAKeySizeMinimum) // #nosec G115 -- the limits reader bounds every value below MaxInt32.
	rsaMaximum := int64(limits.ACMERSAKeySizeMaximum) // #nosec G115 -- the limits reader bounds every value below MaxInt32.
	if err := Validate(acmeSettings(), limits, origin); err != nil {
		t.Fatalf("valid hardware-bound attested ACME refused: %v", err)
	}
	for _, valid := range []func(*Settings){
		func(s *Settings) { s.KeySize = 384 },
		func(s *Settings) { s.ACME.HardwareBound, s.ACME.Attest, s.KeySize = false, false, 521 },
		func(s *Settings) {
			s.ACME.KeyType, s.ACME.HardwareBound, s.ACME.Attest, s.KeySize = ACMEKeyTypeRSA, false, false, rsaMinimum
		},
		func(s *Settings) { s.ACME.ExtendedKeyUsage = nil },
	} {
		settings := acmeSettings()
		valid(&settings)
		if err := Validate(settings, limits, origin); err != nil {
			t.Fatalf("valid ACME variant refused: %+v %v", settings.ACME, err)
		}
	}
	for name, invalid := range map[string]func(*Settings){
		"hardware-bound RSA":      func(s *Settings) { s.ACME.KeyType, s.ACME.Attest, s.KeySize = ACMEKeyTypeRSA, false, 2048 },
		"hardware-bound P-521":    func(s *Settings) { s.KeySize = 521 },
		"hardware-bound P-192":    func(s *Settings) { s.KeySize = 192 },
		"attest without hardware": func(s *Settings) { s.ACME.HardwareBound = false },
		"RSA under the bound": func(s *Settings) {
			s.ACME.KeyType, s.ACME.HardwareBound, s.ACME.Attest, s.KeySize = ACMEKeyTypeRSA, false, false, rsaMinimum-8
		},
		"RSA over the bound": func(s *Settings) {
			s.ACME.KeyType, s.ACME.HardwareBound, s.ACME.Attest, s.KeySize = ACMEKeyTypeRSA, false, false, rsaMaximum+8
		},
		"RSA not a multiple of 8": func(s *Settings) {
			s.ACME.KeyType, s.ACME.HardwareBound, s.ACME.Attest, s.KeySize = ACMEKeyTypeRSA, false, false, 2050
		},
		"unknown curve":        func(s *Settings) { s.ACME.HardwareBound, s.ACME.Attest, s.KeySize = false, false, 300 },
		"unknown key type":     func(s *Settings) { s.ACME.KeyType = "DSA" },
		"http directory":       func(s *Settings) { s.CAURL = "http://acme.example.test/directory" },
		"no ACME options":      func(s *Settings) { s.ACME = nil },
		"ACME options on SCEP": func(s *Settings) { s.Issuer, s.KeySize = IssuerSCEP, 2048 },
		"unknown issuer":       func(s *Settings) { s.Issuer = "est" },
		"bad OID":              func(s *Settings) { s.ACME.ExtendedKeyUsage = []string{"client-auth"} },
		"repeated OID":         func(s *Settings) { s.ACME.ExtendedKeyUsage = []string{"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.2"} },
		"too many OIDs": func(s *Settings) {
			s.ACME.ExtendedKeyUsage = make([]string, limits.ExtendedKeyUsages+1)
			for i := range s.ACME.ExtendedKeyUsage {
				s.ACME.ExtendedKeyUsage[i] = "1.2." + string(rune('1'+i%9)) + "." + string(rune('1'+i/9))
			}
		},
		"encryption-only with Wi-Fi": func(s *Settings) { s.KeyUsage = 4 },
	} {
		settings := acmeSettings()
		invalid(&settings)
		if err := Validate(settings, limits, origin); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The client identifier is a write-only template of the closed variables;
	// a user variable needs the user channel.
	for identifier, want := range map[string]error{
		"device-{{serial_number}}": nil,
		"device-{{secret}}":        ErrInvalid,
		"user-{{user_short_name}}": ErrInvalid,
	} {
		err := ValidateInput(Input{Settings: acmeSettings(), Challenge: []byte(identifier)}, nil, limits, origin)
		if !errors.Is(err, want) && (want != nil || err != nil) {
			t.Errorf("client identifier %q: %v, want %v", identifier, err, want)
		}
	}
	// Review of #1599: switching protocol needs a new secret; the stored SCEP
	// challenge is never reused as the ACME client identifier, or back.
	scep := testSettings()
	if err := ValidateInput(Input{Settings: acmeSettings()}, &scep, limits, origin); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SCEP to ACME without a client identifier = %v", err)
	}
	if err := ValidateInput(Input{Settings: acmeSettings(), Challenge: []byte("client-{{serial_number}}")}, &scep, limits, origin); err != nil {
		t.Fatalf("SCEP to ACME with a client identifier = %v", err)
	}
	acmePrevious := acmeSettings()
	if err := ValidateInput(Input{Settings: testSettings(), RecoveryBoundaryAcknowledged: true}, &acmePrevious, limits, origin); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ACME to SCEP without a challenge = %v", err)
	}
	if err := ValidateInput(Input{Settings: acmeSettings()}, &acmePrevious, limits, origin); err != nil {
		t.Fatalf("ACME revision keeping its client identifier = %v", err)
	}
	user := acmeSettings()
	user.Channel, user.SoleManagementRoute, user.VPN = ChannelUser, false, nil
	if err := ValidateInput(Input{Settings: user, Challenge: []byte("user-{{user_short_name}}")}, nil, limits, origin); err != nil {
		t.Fatalf("user-channel client identifier refused: %v", err)
	}
}

func renderACME(t *testing.T, settings Settings, target schema.Target) ([]map[string]any, error) {
	t.Helper()
	raw, err := RenderProfile(RenderInput{Slug: "lab-acme", Settings: settings, Challenge: []byte("client-{{serial_number}}"), Device: testDevice(), DeliveryID: uuid.New(), Target: target})
	if err != nil {
		return nil, err
	}
	var profile struct {
		PayloadContent []map[string]any `plist:"PayloadContent"`
	}
	if err := plist.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	return profile.PayloadContent, nil
}

// #1599 AC3, AC6: the ACME identity takes the SCEP payload's place in the one
// profile (trusted roots, the identity, then the Wi-Fi and VPN that reference
// it), with Apple's top-level ACMECertificate keys, validated against the
// generated schema for a Mac and for an iPhone.
func TestACMEPayloadRendersForMacAndIOS(t *testing.T) {
	settings := acmeSettings()
	for name, target := range map[string]schema.Target{"macOS": MacDeviceTarget("14.0"), "iOS": IOSDeviceTarget("17.0")} {
		payloads, err := renderACME(t, settings, target)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(payloads) != 3 || payloads[0]["PayloadType"] != PayloadTypeACME || payloads[1]["PayloadType"] != PayloadTypeWiFi || payloads[2]["PayloadType"] != PayloadTypeVPN {
			t.Fatalf("%s order: %v", name, payloads)
		}
		acme := payloads[0]
		if _, wrapped := acme["PayloadContent"]; wrapped {
			t.Fatalf("%s: ACME keys wrapped in PayloadContent", name)
		}
		if acme["DirectoryURL"] != "https://acme.example.test/directory" || acme["ClientIdentifier"] != "client-SERIALFIXTURE1" ||
			acme["KeyType"] != ACMEKeyTypeEC || acme["KeySize"] != uint64(256) && acme["KeySize"] != int64(256) ||
			acme["HardwareBound"] != true || acme["Attest"] != true || acme["UsageFlags"] != uint64(1) && acme["UsageFlags"] != int64(1) {
			t.Fatalf("%s ACME payload: %v", name, acme)
		}
		if usages, _ := acme["ExtendedKeyUsage"].([]any); len(usages) != 1 || usages[0] != "1.3.6.1.5.5.7.3.2" {
			t.Fatalf("%s extended key usage: %v", name, acme["ExtendedKeyUsage"])
		}
		subject := acme["Subject"].([]any)[0].([]any)[0].([]any)
		if subject[0] != "CN" || subject[1] != "mac-SERIALFIXTURE1" {
			t.Fatalf("%s subject: %v", name, acme["Subject"])
		}
		if payloads[1]["PayloadCertificateUUID"] != acme["PayloadUUID"] {
			t.Fatalf("%s: the Wi-Fi does not reference the ACME identity", name)
		}
		_, extractable := acme["KeyIsExtractable"]
		_, allApps := acme["AllowAllAppsAccess"]
		if name == "macOS" && (acme["KeyIsExtractable"] != false || acme["AllowAllAppsAccess"] != false) || name == "iOS" && (extractable || allApps) {
			t.Fatalf("%s key access keys: %v %v", name, acme["KeyIsExtractable"], acme["AllowAllAppsAccess"])
		}
	}
	// Before macOS 14 a Mac takes neither a hardware-bound nor an attested key.
	if _, err := renderACME(t, settings, MacDeviceTarget("13.5")); !errors.Is(err, errRender) {
		t.Fatalf("hardware-bound key on macOS 13: %v", err)
	}
	software := acmeSettings()
	software.ACME.HardwareBound, software.ACME.Attest = false, false
	if _, err := renderACME(t, software, MacDeviceTarget("13.5")); err != nil {
		t.Fatalf("software key on macOS 13.5: %v", err)
	}
	// Before macOS 13.1 there is no ACME payload at all.
	if _, err := renderACME(t, software, MacDeviceTarget("13.0")); !errors.Is(err, errRender) {
		t.Fatalf("ACME on macOS 13.0: %v", err)
	}
	// A client identifier naming a value the device does not report is
	// refused as unresolved.
	device := testDevice()
	device.SerialNumber = ""
	if _, err := RenderProfile(RenderInput{Slug: "lab-acme", Settings: software, Challenge: []byte("client-{{serial_number}}"), Device: device, DeliveryID: uuid.New(), Target: MacDeviceTarget("14.0")}); !errors.Is(err, errUnresolvedTemplate) {
		t.Fatalf("unresolved client identifier: %v", err)
	}
}

func TestBuiltInACMERequiresAttestedDeviceSigningKey(t *testing.T) {
	limits := testLimits(t)
	const origin = "https://mdm.example.test"
	settings := acmeSettings()
	settings.BuiltIn = true
	settings.CAURL = origin + "/mdm/v1/service-ca/acme/directory"
	settings.ACME.ExtendedKeyUsage = nil
	for _, size := range []int64{256, 384} {
		settings.KeySize = size
		if err := Validate(settings, limits, origin); err != nil {
			t.Fatalf("attested key size %d: %v", size, err)
		}
	}
	for name, change := range map[string]func(*Settings){
		"unattested":   func(s *Settings) { s.ACME.Attest = false },
		"user channel": func(s *Settings) { s.Channel = ChannelUser },
		"enrolment CA": func(s *Settings) { s.CAURL = origin + "/mdm/v1/acme/directory" },
		"encryption":   func(s *Settings) { s.KeyUsage = 5 },
		"custom EKU":   func(s *Settings) { s.ACME.ExtendedKeyUsage = []string{"1.3.6.1.5.5.7.3.1"} },
	} {
		candidate := settings
		options := *settings.ACME
		candidate.ACME = &options
		change(&candidate)
		if !errors.Is(Validate(candidate, limits, origin), ErrInvalid) {
			t.Errorf("accepted %s", name)
		}
	}
}

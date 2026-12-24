package profiles

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

func TestValidatorReportsMCXFileVaultControlWithoutRefusal(t *testing.T) {
	validator := fixtureValidator(t)
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.mcx", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.MCX", "PayloadVersion": 1, "PayloadIdentifier": "com.example.mcx.fde", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "dontAllowFDEDisable": true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := validator.Validate(raw, fixtureTarget())
	if err != nil || !profile.ControlsFileVault {
		t.Fatalf("profile=%#v err=%v", profile, err)
	}
}

// Exercise the actual unsigned-plist consumer, not just generated support rows.
// Raw uploads have no canonical selector and must refuse mixed variant verdicts.
func TestValidatorRawProfileSharedVariantsFailClosed(t *testing.T) {
	validator := fixtureValidator(t)
	for _, tc := range []struct {
		name, payload, os, version string
		fields                     map[string]any
		allowed                    bool
	}{
		{"MCX mixed floors", "com.apple.MCX", "macOS", "10.8", nil, false},
		{"MCX agreeing support", "com.apple.MCX", "macOS", "15", nil, true},
		{"SSO mixed key", "com.apple.extensiblesso", "iOS", "18", map[string]any{"TeamIdentifier": "SYNTHETIC"}, false},
		{"SSO agreeing key", "com.apple.extensiblesso", "macOS", "15", map[string]any{"TeamIdentifier": "SYNTHETIC"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]any{"PayloadType": tc.payload, "PayloadVersion": 1, "PayloadIdentifier": "com.example.variant.payload", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
			for key, value := range tc.fields {
				payload[key] = value
			}
			raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.variant", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "PayloadContent": []any{payload}})
			if err != nil {
				t.Fatal(err)
			}
			target := fixtureTarget()
			target.OS, target.OSVersion = tc.os, tc.version
			profile, err := validator.Validate(raw, target)
			if tc.allowed {
				if err != nil || !bytes.Equal(profile.Raw, raw) {
					t.Fatalf("agreeing variants lost exact unsigned profile: %v", err)
				}
			} else if !errors.Is(err, ErrInvalidProfile) || profile.Raw != nil {
				t.Fatalf("ambiguous raw upload accepted: %v", err)
			}
		})
	}
}

func TestValidatorAcceptsExactUnsignedXMLAndMapsNestedGeneratedKeys(t *testing.T) {
	t.Parallel()
	validator := fixtureValidator(t)
	raw := []byte(validProfileXML())
	profile, err := validator.Validate(raw, fixtureTarget())
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if string(profile.Raw) != string(raw) || profile.ProfileIdentifier != "com.example.profile" || len(profile.PayloadTypes) != 1 {
		t.Fatalf("profile = %#v", profile)
	}
}

func TestValidatorRejectsReservedEnrolmentIdentifiers(t *testing.T) {
	validator := fixtureValidator(t)
	for _, identifier := range []string{"app.brewmdm.enrollment", "app.brewmdm.enrollment.scep", "app.brewmdm.enrollment.mdm", "app.brewmdm.other"} {
		t.Run(identifier, func(t *testing.T) {
			raw := strings.Replace(validProfileXML(), "com.example.profile", identifier, 1)
			if _, err := validator.Validate([]byte(raw), fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("reserved profile identifier accepted: %v", err)
			}
		})
	}
}

func TestValidatorRejectsReservedChildIdentifiersAndEnrolmentPayloadTypes(t *testing.T) {
	validator := fixtureValidator(t)
	for _, candidate := range []struct {
		name, before, after string
	}{
		{"reserved child identifier", "com.example.payload", "app.brewmdm.enrollment.scep"},
		{"other reserved child identifier", "com.example.payload", "app.brewmdm.internal"},
		{"MDM payload type", "com.apple.TCC.configuration-profile-policy", "com.apple.mdm"},
		{"SCEP payload type", "com.apple.TCC.configuration-profile-policy", "com.apple.security.scep"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			raw := []byte(strings.Replace(validProfileXML(), candidate.before, candidate.after, 1))
			if _, err := validator.Inspect(raw); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("Inspect reserved profile = %v", err)
			}
			if _, err := validator.Validate(raw, fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("Validate reserved profile = %v", err)
			}
		})
	}
}

func TestValidatorRejectsPPCPSemanticBypassInRawUpload(t *testing.T) {
	t.Parallel()
	validator := fixtureValidator(t)
	raw := []byte(strings.Replace(validProfileXML(), "<string>Allow</string>", "<string>Permit</string>", 1))
	// Apple key validation is not enough: the shared semantic validator must
	// reject a malformed grant on raw upload.
	if _, err := validator.Validate(raw, fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("Validate() error = %v, want invalid PPPC profile", err)
	}
}

func TestValidatorEnforcesPPCPCrossFieldRules(t *testing.T) {
	t.Parallel()
	validator := fixtureValidator(t)
	base := validProfileXML()
	for name, raw := range map[string]string{
		"both Allowed and Authorization": strings.Replace(base, "<key>Authorization</key><string>Allow</string>", "<key>Allowed</key><true/><key>Authorization</key><string>Allow</string>", 1),
		"AppleEvents receiver missing":   strings.Replace(base, "<key>AddressBook</key>", "<key>AppleEvents</key>", 1),
		"receiver outside AppleEvents":   strings.Replace(base, "<key>Authorization</key><string>Allow</string>", "<key>Authorization</key><string>Allow</string><key>AEReceiverIdentifier</key><string>com.example.target</string><key>AEReceiverIdentifierType</key><string>bundleID</string><key>AEReceiverCodeRequirement</key><string>identifier com.example.target</string>", 1),
		"grant denial-only service":      strings.Replace(base, "<key>AddressBook</key>", "<key>Camera</key>", 1),
		"standard user wrong service":    strings.Replace(base, "<string>Allow</string>", "<string>AllowStandardUserToSetSystemService</string>", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := validator.Validate([]byte(raw), fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("Validate() error=%v", err)
			}
		})
	}
}

func TestValidatorRejectsAnyCMSBeforeTrustOrPlistProcessing(t *testing.T) {
	t.Parallel()
	validator := fixtureValidator(t)
	for _, raw := range [][]byte{signedFixture(t, []byte(validProfileXML()), false), signedFixture(t, []byte(validProfileXML()), true)} {
		if !HasAttachedCMSSignature(raw) {
			t.Fatal("signed fixture was not detected")
		}
		if _, err := validator.Validate(raw, fixtureTarget()); !errors.Is(err, ErrSignedProfile) {
			t.Fatalf("Validate() error = %v, want signed-profile refusal", err)
		}
	}
}

func TestOpenSSLSignatureStrippingRestoresGeneratedProfileBytes(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is unavailable")
	}
	directory := t.TempDir()
	unsigned := filepath.Join(directory, "unsigned.mobileconfig")
	key := filepath.Join(directory, "test-key.pem")
	certificate := filepath.Join(directory, "test-cert.pem")
	signed := filepath.Join(directory, "signed.mobileconfig")
	restored := filepath.Join(directory, "restored.mobileconfig")
	raw := []byte(validProfileXML())
	if err := os.WriteFile(unsigned, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range [][]string{
		{"req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=profile-test", "-keyout", key, "-out", certificate},
		{"smime", "-sign", "-binary", "-nodetach", "-in", unsigned, "-signer", certificate, "-inkey", key, "-outform", "DER", "-out", signed},
		{"smime", "-verify", "-binary", "-inform", "DER", "-in", signed, "-noverify", "-out", restored},
	} {
		// #nosec G204 -- arguments are fixed test commands and private temporary paths.
		if output, err := exec.Command("openssl", command...).CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v: %s", command, err, output)
		}
	}
	got, err := os.ReadFile(restored) // #nosec G304 -- generated test artifact in t.TempDir.
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("restored profile matches = %t, error = %v", bytes.Equal(got, raw), err)
	}
}

func TestValidatorRejectsUnknownNestedRawKey(t *testing.T) {
	t.Parallel()
	validator := fixtureValidator(t)
	raw := []byte(strings.Replace(validProfileXML(), "</dict></array>", "<key>UnknownNestedKey</key><string>nope</string></dict></array>", 1))
	if _, err := validator.Validate(raw, fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("Validate() error = %v, want invalid profile", err)
	}
}

func TestValidatorRejectsNestedPayloadEnvelopeKey(t *testing.T) {
	t.Parallel()
	validator := fixtureValidator(t)
	raw := []byte(strings.Replace(validProfileXML(), "<key>Identifier</key><string>com.example.app</string>", "<key>Identifier</key><string>com.example.app</string><key>PayloadDescription</key><string>bypass</string>", 1))
	if _, err := validator.Validate(raw, fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("Validate() error = %v, want invalid profile", err)
	}
}

func TestValidatorPreservesStrictPlistValidation(t *testing.T) {
	t.Parallel()
	validator := fixtureValidator(t)
	values := []string{
		strings.Replace(validProfileXML(), "<key>PayloadIdentifier</key><string>com.example.payload</string>", "<key>PayloadIdentifier</key><string>com.example.payload</string><key>PayloadIdentifier</key><string>duplicate</string>", 1),
		strings.Replace(validProfileXML(), "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", 1),
		strings.Replace(validProfileXML(), "</dict></plist>", "<key>Deep</key>"+strings.Repeat("<dict><key>Deep</key>", maximumPlistDepth+1)+"<string>value</string>"+strings.Repeat("</dict>", maximumPlistDepth+1)+"</dict></plist>", 1),
	}
	for _, raw := range values {
		if _, err := validator.Validate([]byte(raw), fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("Validate() error = %v, want invalid profile", err)
		}
	}
}

func TestNewValidatorRejectsNoLimit(t *testing.T) {
	t.Parallel()
	if _, err := NewValidator(0); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("NewValidator() error = %v", err)
	}
}

func fixtureValidator(t *testing.T) *Validator {
	t.Helper()
	validator, err := NewValidator(1 << 20)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}
	return validator
}

func fixtureTarget() schema.Target {
	return schema.Target{OS: "macOS", OSVersion: "14.0", Channel: "device", Enrollment: "device", Scope: "system"}
}

func signedFixture(t *testing.T, content []byte, detached bool) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "profile test signer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := signed.AddSigner(certificate, key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	if detached {
		signed.Detach()
	}
	raw, err := signed.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func validProfileXML() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.profile</string>
<key>PayloadUUID</key><string>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</string>
<key>PayloadDisplayName</key><string>Example profile</string>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.payload</string>
<key>PayloadUUID</key><string>bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb</string>
<key>Services</key><dict><key>AddressBook</key><array><dict><key>Identifier</key><string>com.example.app</string><key>IdentifierType</key><string>bundleID</string><key>CodeRequirement</key><string>identifier com.example.app</string><key>Authorization</key><string>Allow</string></dict></array></dict>
</dict></array></dict></plist>`
}

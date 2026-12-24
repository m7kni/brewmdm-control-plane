package servicecert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	_ "crypto/md5" // #nosec G501 -- signs a test fixture root that the validator must refuse.
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" // #nosec G505 -- signs a legacy test fixture root the validator must admit.
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// testCertificate issues a fixture certificate. parent nil means self-signed.
func testCertificate(t *testing.T, name string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: ca,
	}
	if ca {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	signer, signerKey := template, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, certificate, key
}

func testRoot(t *testing.T, name string) []byte {
	der, _, _ := testCertificate(t, name, true, nil, nil)
	return der
}

func trustedSettings(t *testing.T) Settings {
	settings := testSettings()
	settings.TrustAnchors = [][]byte{testRoot(t, "Lab Root A"), testRoot(t, "Lab Root B")}
	settings.WiFi.TrustedServerNames = []string{"radius.example.test", "*.radius.example.test"}
	return settings
}

func renderFor(t *testing.T, settings Settings, target schema.Target) (map[string]any, []map[string]any) {
	t.Helper()
	raw, err := RenderProfile(RenderInput{Slug: "lab-network", Settings: settings, Challenge: []byte(testChallenge), Device: testDevice(), DeliveryID: uuid.MustParse("44444444-4444-4444-8444-444444444444"), Target: target})
	if err != nil {
		t.Fatalf("%s: %v", target.OS, err)
	}
	var profile map[string]any
	if err := plist.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	content := []map[string]any{}
	for _, item := range profile["PayloadContent"].([]any) {
		content = append(content, item.(map[string]any))
	}
	return profile, content
}

func supervisedIPad() schema.Target {
	return schema.Target{OS: "iOS", OSVersion: "18.0", Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "ios", ModelFamily: "iPad", SupervisionKnown: true, Supervised: true}
}

// The trust chain travels in the one profile in dependency order: each trusted
// root, then the identity, then the Wi-Fi and VPN. The Wi-Fi pins the roots by
// PayloadCertificateAnchorUUID and names its accepted servers. The root body is
// plist data, exactly the configured certificate. Mac and iOS get the same
// chain; only the Mac profile carries the macOS PayloadScope key.
func TestTrustAnchorsPrecedeTheIdentityAndTheWiFiPinsThem(t *testing.T) {
	settings := trustedSettings(t)
	for _, target := range []schema.Target{MacDeviceTarget("15.0"), IOSDeviceTarget("18.0"), supervisedIPad()} {
		profile, content := renderFor(t, settings, target)
		types := []string{}
		for _, payload := range content {
			types = append(types, payload["PayloadType"].(string))
		}
		if strings.Join(types, ",") != "com.apple.security.root,com.apple.security.root,com.apple.security.scep,com.apple.wifi.managed,com.apple.vpn.managed" {
			t.Fatalf("%s payload order = %v", target.ModelFamily, types)
		}
		anchors := []any{}
		for index := range 2 {
			body, ok := content[index]["PayloadContent"].([]byte)
			if !ok || !bytes.Equal(body, settings.TrustAnchors[index]) {
				t.Fatalf("%s root %d body = %T, not the configured certificate as data", target.ModelFamily, index, content[index]["PayloadContent"])
			}
			anchors = append(anchors, content[index]["PayloadUUID"])
		}
		wifi := content[3]
		if wifi["PayloadCertificateUUID"] != content[2]["PayloadUUID"] {
			t.Fatalf("%s Wi-Fi does not use the identity", target.ModelFamily)
		}
		eap := wifi["EAPClientConfiguration"].(map[string]any)
		if pinned, _ := eap["PayloadCertificateAnchorUUID"].([]any); !slices.Equal(pinned, anchors) {
			t.Fatalf("%s Wi-Fi anchors = %#v, want %#v", target.ModelFamily, eap["PayloadCertificateAnchorUUID"], anchors)
		}
		if names, _ := eap["TLSTrustedServerNames"].([]any); len(names) != 2 || names[0] != "radius.example.test" || names[1] != "*.radius.example.test" {
			t.Fatalf("%s trusted server names = %#v", target.ModelFamily, names)
		}
		if _, scoped := profile["PayloadScope"]; scoped != (target.Platform == "macos") {
			t.Fatalf("%s PayloadScope present=%v", target.ModelFamily, scoped)
		}
	}
	// Without trust configured the Wi-Fi carries neither key.
	_, content := renderFor(t, testSettings(), IOSDeviceTarget(""))
	eap := content[1]["EAPClientConfiguration"].(map[string]any)
	if _, ok := eap["PayloadCertificateAnchorUUID"]; ok {
		t.Fatal("anchors pinned without trust anchors")
	}
	if _, ok := eap["TLSTrustedServerNames"]; ok {
		t.Fatal("server names set without configuration")
	}
}

// Every payload is judged by the generated Apple schema for the actual target.
// Apple forbids the device VPN payload under User Enrollment, so a VPN
// configuration does not render for a User Enrollment iPhone or Mac while its
// Wi-Fi-only variant does; device enrolments of every kind render both.
func TestRenderFollowsTheGeneratedSchemaForEachTarget(t *testing.T) {
	ueIPhone := schema.Target{OS: "iOS", OSVersion: "18.0", Channel: "device", Enrollment: "user", Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true}
	ueMac := schema.Target{OS: "macOS", OSVersion: "15.0", Channel: "device", Enrollment: "user", Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true}
	unknownIPhone := IOSDeviceTarget("18.0")
	unknownIPhone.SupervisionKnown = false
	withVPN := trustedSettings(t)
	withoutVPN := trustedSettings(t)
	withoutVPN.VPN = nil
	device := testDevice()
	for name, target := range map[string]schema.Target{
		"Mac": MacDeviceTarget("15.0"), "unsupervised iPhone": IOSDeviceTarget("18.0"), "supervision unknown iPhone": unknownIPhone,
		"supervised iPad": supervisedIPad(), "User Enrollment iPhone": ueIPhone, "User Enrollment Mac": ueMac,
	} {
		userEnrollment := target.Enrollment == "user"
		// The expectation is read from the generated tables, not restated.
		vpnRefused := schema.Validate(schema.FamilyProfile, PayloadTypeVPN, target) != nil
		if vpnRefused != userEnrollment {
			t.Fatalf("%s: generated VPN availability changed (refused=%v)", name, vpnRefused)
		}
		if got := renders("lab-network", withVPN, device, target); got == vpnRefused {
			t.Fatalf("%s: VPN configuration renders=%v, generated schema refuses=%v", name, got, vpnRefused)
		}
		if !renders("lab-network", withoutVPN, device, target) {
			t.Fatalf("%s: Wi-Fi-only configuration with trust refused", name)
		}
	}
	// A User Enrollment device reports no serial number or UDID, so a template
	// that needs them cannot render for it.
	if renders("lab-network", withoutVPN, DeviceFacts{EnrolmentID: device.EnrolmentID}, ueIPhone) {
		t.Fatal("rendered a serial-number template without the value")
	}
}

func TestTrustValidationAdmitsOnlyDistinctSelfSignedCAs(t *testing.T) {
	limits := testLimits(t)
	rootDER, root, rootKey := testCertificate(t, "Lab Root", true, nil, nil)
	intermediate, _, _ := testCertificate(t, "Lab Intermediate", true, root, rootKey)
	leaf, _, _ := testCertificate(t, "radius.example.test", false, nil, nil)
	mutate := func(change func(*Settings)) Settings {
		settings := trustedSettings(t)
		change(&settings)
		return settings
	}
	if err := Validate(mutate(func(s *Settings) { s.TrustAnchors = [][]byte{rootDER} }), limits, ""); err != nil {
		t.Fatalf("self-signed root refused: %v", err)
	}
	tooMany := [][]byte{}
	for index := range int(limits.TrustAnchors) + 1 { // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		tooMany = append(tooMany, testRoot(t, "Root "+string(rune('A'+index))))
	}
	tooManyNames := []string{}
	for index := range int(limits.TrustedServerNames) + 1 { // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		tooManyNames = append(tooManyNames, "radius"+string(rune('a'+index))+".example.test")
	}
	for name, settings := range map[string]Settings{
		"intermediate":      mutate(func(s *Settings) { s.TrustAnchors = [][]byte{intermediate} }),
		"self-signed leaf":  mutate(func(s *Settings) { s.TrustAnchors = [][]byte{leaf} }),
		"not a certificate": mutate(func(s *Settings) { s.TrustAnchors = [][]byte{[]byte("-----BEGIN PRIVATE KEY-----")} }),
		"trailing data":     mutate(func(s *Settings) { s.TrustAnchors = [][]byte{append(slices.Clone(rootDER), 0)} }),
		"empty":             mutate(func(s *Settings) { s.TrustAnchors = [][]byte{{}} }),
		"duplicate":         mutate(func(s *Settings) { s.TrustAnchors = [][]byte{rootDER, rootDER} }),
		"too many anchors":  mutate(func(s *Settings) { s.TrustAnchors = tooMany }),
		"oversized anchor": mutate(func(s *Settings) {
			s.TrustAnchors = [][]byte{bytes.Repeat([]byte{0x30}, int(limits.TrustAnchorBytes)+1)}
		}), // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		"server name space":  mutate(func(s *Settings) { s.WiFi.TrustedServerNames = []string{"radius example"} }),
		"server name scheme": mutate(func(s *Settings) { s.WiFi.TrustedServerNames = []string{"https://radius.example.test"} }),
		"server name dup":    mutate(func(s *Settings) { s.WiFi.TrustedServerNames = []string{"radius.example.test", "RADIUS.example.test"} }),
		"server name empty":  mutate(func(s *Settings) { s.WiFi.TrustedServerNames = []string{""} }),
		"too many names":     mutate(func(s *Settings) { s.WiFi.TrustedServerNames = tooManyNames }),
	} {
		if err := Validate(settings, limits, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

// Staged replacement on the sole management route: adding a root or a server
// name only widens trust and needs no acknowledgement; removing one, or
// pinning trust where there was none, can refuse the network's server and cut
// the device's only route to MDM, so it needs a fresh acknowledgement. Without
// the declared boundary no trust change needs one.
func TestNarrowingSoleRouteTrustNeedsAFreshAcknowledgement(t *testing.T) {
	limits := testLimits(t)
	oldRoot, newRoot := testRoot(t, "Old Root"), testRoot(t, "New Root")
	base := func(anchors [][]byte, names ...string) Settings {
		settings := testSettings()
		settings.SoleManagementRoute = true
		settings.TrustAnchors = anchors
		settings.WiFi.TrustedServerNames = names
		return settings
	}
	installed := base([][]byte{oldRoot}, "radius.example.test")
	for name, tc := range map[string]struct {
		previous, next Settings
		narrows        bool
	}{
		"stage a new root":       {installed, base([][]byte{oldRoot, newRoot}, "radius.example.test"), false},
		"retire the old root":    {base([][]byte{oldRoot, newRoot}, "radius.example.test"), base([][]byte{newRoot}, "radius.example.test"), true},
		"swap roots at once":     {installed, base([][]byte{newRoot}, "radius.example.test"), true},
		"pin roots from none":    {base(nil, "radius.example.test"), installed, true},
		"drop every root":        {installed, base(nil, "radius.example.test"), true},
		"add a server name":      {installed, base([][]byte{oldRoot}, "radius.example.test", "radius2.example.test"), false},
		"remove a server name":   {base([][]byte{oldRoot}, "radius.example.test", "radius2.example.test"), installed, true},
		"pin names from none":    {base([][]byte{oldRoot}), installed, true},
		"case-only name change":  {installed, base([][]byte{oldRoot}, "RADIUS.example.test"), false},
		"reorder roots and keep": {base([][]byte{oldRoot, newRoot}), base([][]byte{newRoot, oldRoot}), false},
	} {
		if got := LeavesRecoveryBoundary(&tc.previous, tc.next); got != tc.narrows {
			t.Errorf("%s: leaves boundary = %v, want %v", name, got, tc.narrows)
		}
		input := Input{Settings: tc.next, RecoveryBoundaryAcknowledged: false}
		// The next revision still declares the boundary, so every save needs an
		// acknowledgement; the delivery-time rule is LeavesRecoveryBoundary.
		if err := ValidateInput(input, &tc.previous, limits, ""); !errors.Is(err, ErrAcknowledgementRequired) {
			t.Errorf("%s: saved without acknowledgement: %v", name, err)
		}
		plainPrevious, plainNext := tc.previous, tc.next
		plainPrevious.SoleManagementRoute, plainNext.SoleManagementRoute = false, false
		if LeavesRecoveryBoundary(&plainPrevious, plainNext) || AcknowledgementRequired(&plainPrevious, plainNext) {
			t.Errorf("%s: trust change without the boundary needs acknowledgement", name)
		}
	}
}

// legacyRoot builds a self-signed RSA CA signed with an algorithm Go no longer
// issues (SHA-1 or MD5), by assembling and signing the TBS certificate itself.
func legacyRoot(t *testing.T, hash crypto.Hash, oid asn1.ObjectIdentifier, basicConstraints bool) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	name, err := asn1.Marshal(pkix.Name{CommonName: "Legacy Root"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	type validity struct{ NotBefore, NotAfter time.Time }
	type tbs struct {
		Version      int `asn1:"explicit,tag:0"`
		SerialNumber *big.Int
		Signature    pkix.AlgorithmIdentifier
		Issuer       asn1.RawValue
		Validity     validity
		Subject      asn1.RawValue
		PublicKey    asn1.RawValue
		Extensions   []pkix.Extension `asn1:"optional,explicit,tag:3"`
	}
	algorithm := pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.NullRawValue}
	body := tbs{Version: 2, SerialNumber: big.NewInt(7), Signature: algorithm, Issuer: asn1.RawValue{FullBytes: name},
		Validity: validity{time.Now().Add(-time.Hour).UTC().Truncate(time.Second), time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)},
		Subject:  asn1.RawValue{FullBytes: name}, PublicKey: asn1.RawValue{FullBytes: publicKey}}
	if basicConstraints {
		value, err := asn1.Marshal(struct {
			IsCA bool `asn1:"optional"`
		}{true})
		if err != nil {
			t.Fatal(err)
		}
		body.Extensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: value}}
	}
	raw, err := asn1.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	digest := hash.New()
	digest.Write(raw)
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, hash, digest.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: raw}, algorithm, asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatalf("fixture root does not parse: %v", err)
	}
	return der
}

// Long-lived enterprise roots are often SHA-1 signed; a root's self-signature
// carries no trust (the root is trusted because it is configured), so SHA-1
// is admitted. MD5 is still refused, and so is a root without basic
// constraints.
func TestTrustAnchorSignatureAlgorithms(t *testing.T) {
	limits := testLimits(t)
	sha1WithRSA := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	md5WithRSA := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 4}
	with := func(root []byte) Settings {
		settings := testSettings()
		settings.TrustAnchors = [][]byte{root}
		return settings
	}
	if err := Validate(with(legacyRoot(t, crypto.SHA1, sha1WithRSA, true)), limits, ""); err != nil {
		t.Fatalf("SHA-1 self-signed root refused: %v", err)
	}
	if err := Validate(with(legacyRoot(t, crypto.MD5, md5WithRSA, true)), limits, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("MD5 self-signed root = %v", err)
	}
	if err := Validate(with(legacyRoot(t, crypto.SHA1, sha1WithRSA, false)), limits, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("root without basic constraints = %v", err)
	}
}

// settingsBytes is the revision table's settings CHECK, so a settings document
// the service admits is never refused by the database. The CHECK measures the
// jsonb text form, which adds a space after each separator; requestBytes is
// enough below settingsBytes that a document built from one request cannot
// reach it.
func TestSettingsBytesMatchesTheRevisionCheck(t *testing.T) {
	limits := testLimits(t)
	fragment, err := os.ReadFile("../../../db/schema/000000001081_mdm_service_certificates.sql")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`octet_length\(settings::text\) <= ([0-9]+)`).FindSubmatch(fragment)
	if match == nil || string(match[1]) != strconv.FormatUint(limits.SettingsBytes, 10) {
		t.Fatalf("revision settings CHECK = %q, settingsBytes = %d", match, limits.SettingsBytes)
	}
	if limits.RequestBytes+limits.RequestBytes/4 > limits.SettingsBytes {
		t.Fatalf("requestBytes %d leaves no room for jsonb text growth under settingsBytes %d", limits.RequestBytes, limits.SettingsBytes)
	}
}

package inventory

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// appleCertificateListExample is Apple's own CertificateList response example
// (apple/device-management, copied under internal/mdm/command/testdata with
// its licence). Its first certificate is a well-formed root; its second has a
// malformed validity time, which is what an unparseable certificate from a
// device looks like.
const appleCertificateListExample = "../command/testdata/results/apple/certificate.list/example2.plist"

func readAppleCertificateList(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(appleCertificateListExample)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func text(value *string) string {
	if value == nil {
		return "<nil>"
	}
	return *value
}

// #1597 AC1, AC5: the DER Data Apple sends is parsed for every field Apple
// never sends separately, and a certificate that cannot be parsed is kept as
// unreadable with what the device did say about it.
func TestCertificateListParsesApplesResponseExample(t *testing.T) {
	certificates, observed, ok := ParseCertificateList(readAppleCertificateList(t))
	if !ok || observed != 2 || len(certificates) != 2 {
		t.Fatalf("parsed %d of %d (ok=%v)", len(certificates), observed, ok)
	}
	root := certificates[0]
	const name = "CN=MC Root Cert,OU=Device Management,O=Apple Inc.,L=Cupertino,ST=California,C=US"
	if root.Source != CertificateSourceList || root.Key != "0" || root.State != CertificateParsed ||
		text(root.CommonName) != "Example Root Cert" || text(root.Subject) != name || text(root.Issuer) != name ||
		text(root.SerialNumber) != "B595753266B3A50E" || root.IsIdentity == nil || *root.IsIdentity ||
		text(root.SHA256) != "9a5c3d0658520d8a5e5ce8925a971eaa6450eaa631803710d7b53377f649c266" {
		t.Fatalf("root certificate = %+v subject=%s issuer=%s serial=%s fingerprint=%s", root, text(root.Subject), text(root.Issuer), text(root.SerialNumber), text(root.SHA256))
	}
	if root.NotBefore == nil || !root.NotBefore.Equal(time.Date(2019, 5, 1, 7, 14, 31, 0, time.UTC)) ||
		root.NotAfter == nil || !root.NotAfter.Equal(time.Date(2029, 4, 28, 7, 14, 31, 0, time.UTC)) {
		t.Fatalf("root validity = %v to %v", root.NotBefore, root.NotAfter)
	}
	identity := certificates[1]
	if identity.State != CertificateUnreadable || identity.Key != "1" || text(identity.CommonName) != "Device Certificate" ||
		identity.IsIdentity == nil || !*identity.IsIdentity || identity.SHA256 == nil ||
		identity.Subject != nil || identity.Issuer != nil || identity.SerialNumber != nil || identity.NotBefore != nil || identity.NotAfter != nil {
		t.Fatalf("unparseable identity = %+v", identity)
	}
}

// #1597 AC2: the projection keeps CommonName and IsIdentity, asks for none of
// the keys Apple never sends, and never stores the certificate bytes.
func TestCertificateListProjectionKeepsIsIdentityAndNoUnsentKeys(t *testing.T) {
	facts, err := Project("CertificateList", readAppleCertificateList(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, fact := range facts {
		got[fact.Path] = fact.Value
	}
	want := map[string]any{
		"CertificateList/_observedCount":               2,
		"CertificateList/CertificateList/0/CommonName": "Example Root Cert",
		"CertificateList/CertificateList/0/IsIdentity": false,
		"CertificateList/CertificateList/1/CommonName": "Device Certificate",
		"CertificateList/CertificateList/1/IsIdentity": true,
	}
	if len(got) != len(want) {
		t.Fatalf("facts = %v", got)
	}
	for path, value := range want {
		if got[path] != value {
			t.Fatalf("fact %s = %v, want %v (all %v)", path, got[path], value, got)
		}
	}
	for _, unsent := range []string{"Issuer", "SerialNumber", "NotValidAfter", "NotValidBefore", "Data"} {
		for _, key := range certificateKeys {
			if key == unsent {
				t.Fatalf("projection still asks for %s", unsent)
			}
		}
	}
}

// #1597 AC4, AC5: expired at not-after, expiring inside the window (its edge
// included), valid beyond it, unknown without a readable expiry.
func TestCertificateExpiryStateBoundaries(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	window := 30 * 24 * time.Hour
	at := func(d time.Duration) *time.Time { value := now.Add(d); return &value }
	for _, tc := range []struct {
		name     string
		notAfter *time.Time
		want     string
	}{
		{"long expired", at(-24 * time.Hour), CertificateExpired},
		{"expires now", at(0), CertificateExpired},
		{"one nanosecond left", at(time.Nanosecond), CertificateExpiring},
		{"window edge", at(window), CertificateExpiring},
		{"just beyond the window", at(window + time.Nanosecond), CertificateValid},
		{"unreadable", nil, CertificateUnknown},
	} {
		if got := ExpiryState(tc.notAfter, now, window); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	if CertificateExpiryWindow() != 30*24*time.Hour {
		t.Fatalf("shipped expiry window = %v", CertificateExpiryWindow())
	}
}

func constructedCertificate(t *testing.T, commonName string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(0x1597), Subject: pkix.Name{CommonName: commonName, Organization: []string{"Example Org"}},
		NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// #1597 AC1, AC5: the declarative security.certificate.list element is parsed
// from its base64 DER, an element whose data is not a certificate is kept as
// unreadable, and an incremental removal is reported, not stored.
func TestDeclarativeCertificateListIsParsed(t *testing.T) {
	notAfter := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	der := constructedCertificate(t, "Wi-Fi identity", notAfter)
	value := json.RawMessage(`[
{"identifier":"cert-wifi","declaration-identifier":"com.example.wifi","subject-summary":"Wi-Fi identity","is-identity":true,"data":"` + base64.StdEncoding.EncodeToString(der) + `"},
{"identifier":"cert-broken","subject-summary":"Broken","is-identity":false,"data":"AQ=="},
{"identifier":"cert-gone","_removed":true}]`)
	certificates, removed, ok := ParseDeclarativeCertificates(value)
	if !ok || len(certificates) != 2 || len(removed) != 1 || removed[0] != "cert-gone" {
		t.Fatalf("parsed %+v removed %v ok %v", certificates, removed, ok)
	}
	wifi := certificates[0]
	if wifi.Source != CertificateSourceDeclarative || wifi.Key != "cert-wifi" || wifi.State != CertificateParsed ||
		text(wifi.DeclarationIdentifier) != "com.example.wifi" || text(wifi.CommonName) != "Wi-Fi identity" ||
		text(wifi.Subject) != "CN=Wi-Fi identity,O=Example Org" || text(wifi.SerialNumber) != "1597" ||
		wifi.NotAfter == nil || !wifi.NotAfter.Equal(notAfter) || wifi.IsIdentity == nil || !*wifi.IsIdentity {
		t.Fatalf("declarative identity = %+v", wifi)
	}
	broken := certificates[1]
	if broken.State != CertificateUnreadable || text(broken.CommonName) != "Broken" || broken.SHA256 == nil || broken.NotAfter != nil {
		t.Fatalf("broken element = %+v", broken)
	}
	for _, invalid := range []string{`{}`, `null`, `[{"subject-summary":"no identifier"}]`, `[{"identifier":"a"},{"identifier":"a"}]`} {
		if _, _, ok := ParseDeclarativeCertificates(json.RawMessage(invalid)); ok {
			t.Errorf("accepted %s", invalid)
		}
	}
}

func TestCertificateListThatIsNotAPlistIsNotAList(t *testing.T) {
	if _, observed, ok := ParseCertificateList([]byte("not a plist")); ok || observed != 0 {
		t.Fatal("unreadable reply treated as a list")
	}
}

func installProfileCommandFor(t *testing.T, profile []byte) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": "0001", "Command": map[string]any{"RequestType": "InstallProfile", "Payload": profile}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func profileWith(t *testing.T, payloadTypes ...string) []byte {
	t.Helper()
	content := make([]any, 0, len(payloadTypes))
	for _, payloadType := range payloadTypes {
		content = append(content, map[string]any{"PayloadType": payloadType, "PayloadIdentifier": "com.example." + payloadType, "PayloadUUID": "00000000-0000-4000-8000-000000000001", "PayloadVersion": 1})
	}
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadContent": content, "PayloadIdentifier": "com.example.profile", "PayloadUUID": "00000000-0000-4000-8000-000000000002", "PayloadVersion": 1})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// #1597 AC3: a profile is a certificate profile when it carries a
// certificate or identity payload, signed or not.
func TestInstallProfileCarriesCertificate(t *testing.T) {
	signed := func(profile []byte) []byte {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Profile signer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(certificateDER)
		if err != nil {
			t.Fatal(err)
		}
		data, err := pkcs7.NewSignedData(profile)
		if err != nil {
			t.Fatal(err)
		}
		if err := data.AddSigner(certificate, key, pkcs7.SignerInfoConfig{}); err != nil {
			t.Fatal(err)
		}
		out, err := data.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, tc := range []struct {
		name    string
		command []byte
		want    bool
	}{
		{"pkcs12 identity", installProfileCommandFor(t, profileWith(t, "com.apple.wifi.managed", "com.apple.security.pkcs12")), true},
		{"trusted root", installProfileCommandFor(t, profileWith(t, "com.apple.security.root")), true},
		{"scep", installProfileCommandFor(t, profileWith(t, "com.apple.security.scep")), true},
		{"acme", installProfileCommandFor(t, profileWith(t, "com.apple.security.acme")), true},
		{"signed pem", installProfileCommandFor(t, signed(profileWith(t, "com.apple.security.pem"))), true},
		{"no certificate", installProfileCommandFor(t, profileWith(t, "com.apple.wifi.managed", "com.apple.dock")), false},
		{"signed without certificate", installProfileCommandFor(t, signed(profileWith(t, "com.apple.dock"))), false},
		{"unreadable profile", installProfileCommandFor(t, []byte("not a profile")), false},
		{"not a command", []byte("queued-command"), false},
	} {
		if got := InstallProfileCarriesCertificate(tc.command); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if strings.Contains(string(installProfileCommandFor(t, profileWith(t))), "security") {
		t.Fatal("fixture leaks a certificate payload type")
	}
}

package inventory

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

// oversizedSerialFixture is a synthetic certificate whose serial is 80 bytes
// (160 hexadecimal digits), over the stored bound. Its signature is not valid;
// parsing does not check it.
const oversizedSerialFixture = "testdata/oversized-serial.der"

func readOversizedSerial(t *testing.T) []byte {
	t.Helper()
	der, err := os.ReadFile(oversizedSerialFixture)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Review of #1597: a serial over the stored bound never reaches the database
// as given. The certificate is kept as unreadable, with the device's values
// and the fingerprint, on both sources.
func TestOversizedSerialIsKeptAsUnreadable(t *testing.T) {
	der := readOversizedSerial(t)
	raw, err := plist.Marshal(map[string]any{"CertificateList": []any{
		map[string]any{"CommonName": "Oversized serial identity", "IsIdentity": true, "Data": der},
	}})
	if err != nil {
		t.Fatal(err)
	}
	listed, observed, ok := ParseCertificateList(raw)
	if !ok || observed != 1 || len(listed) != 1 {
		t.Fatalf("parsed %d of %d (%v)", len(listed), observed, ok)
	}
	value := json.RawMessage(`[{"identifier":"oversized","subject-summary":"Oversized serial identity","is-identity":true,"data":"` + base64.StdEncoding.EncodeToString(der) + `"}]`)
	declared, _, ok := ParseDeclarativeCertificates(value)
	if !ok || len(declared) != 1 {
		t.Fatalf("declarative parse %v %d", ok, len(declared))
	}
	for _, certificate := range []Certificate{listed[0], declared[0]} {
		if certificate.State != CertificateUnreadable || certificate.SerialNumber != nil || certificate.NotAfter != nil ||
			certificate.SHA256 == nil || text(certificate.CommonName) != "Oversized serial identity" {
			t.Fatalf("oversized serial stored as %+v", certificate)
		}
	}
}

// Review of #1597: device text over the stored bounds is dropped and an
// identifier over the key bound is skipped, so no stored field can fail a
// CHECK constraint.
func TestDeviceTextOverTheBoundsIsNeverStored(t *testing.T) {
	long := strings.Repeat("a", limits.CertificateTextBytes+1)
	key := strings.Repeat("k", limits.CertificateItemKeyBytes+1)
	value := json.RawMessage(`[{"identifier":"` + key + `","subject-summary":"skipped","is-identity":false},{"identifier":"kept","subject-summary":"` + long + `","declaration-identifier":"` + long + `","is-identity":false}]`)
	certificates, _, ok := ParseDeclarativeCertificates(value)
	if !ok || len(certificates) != 1 || certificates[0].Key != "kept" || certificates[0].CommonName != nil || certificates[0].DeclarationIdentifier != nil {
		t.Fatalf("bounded parse %+v %v", certificates, ok)
	}
}

// The stored bounds come from the limits file and never exceed the CHECK
// constraints of mdm_device_certificates, in the fragment and in the
// migration step that creates the table on an existing database.
func TestCertificateBoundsFitTheSchemaConstraints(t *testing.T) {
	steps, err := filepath.Glob("../../../db/migrations/*_mdm_device_certificates.sql")
	if err != nil || len(steps) != 1 {
		t.Fatalf("migration steps %v (%v)", steps, err)
	}
	for _, source := range []string{"../../../db/schema/000000001172_mdm_device_certificates.sql", steps[0]} {
		t.Run(filepath.Base(source), func(t *testing.T) { certificateBoundsFit(t, source) })
	}
}

func certificateBoundsFit(t *testing.T, source string) {
	t.Helper()
	fragment, err := os.ReadFile(source) // #nosec G304 -- fixed schema paths above.
	if err != nil {
		t.Fatal(err)
	}
	number := func(pattern string) int {
		t.Helper()
		match := regexp.MustCompile(pattern).FindSubmatch(fragment)
		if match == nil {
			t.Fatalf("no %s in the fragment", pattern)
		}
		value, _ := strconv.Atoi(string(match[1]))
		return value
	}
	if limits.CertificateItemKeyBytes > number(`octet_length\(item_key\) <= ([0-9]+)`) ||
		limits.CertificateTextBytes > number(`octet_length\(common_name\) <= ([0-9]+)`) ||
		limits.CertificateTextBytes > number(`octet_length\(declaration_identifier\) <= ([0-9]+)`) ||
		limits.CertificateSerialHexDigits > number(`serial_number ~ '\^-\?\[0-9A-F\]\{1,([0-9]+)\}\$'`) {
		t.Fatalf("limits %+v exceed the schema constraints", limits)
	}
}

package declarative

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"testing"
	"time"
)

// #1597 AC1: the declarative security.certificate.list item, nested on the
// wire as Apple sends it, is parsed from its DER into device certificate
// inventory; an incremental removal deletes that certificate.
func TestDeclarativeCertificateListFeedsDeviceCertificateInventory(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{SerialNumber: big.NewInt(0xABC), Subject: pkix.Name{CommonName: "Managed Wi-Fi"}, NotBefore: notAfter.AddDate(-1, 0, 0), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	data := base64.StdEncoding.EncodeToString(der)
	full := `{"StatusItems":{"security":{"certificate":{"list":[{"identifier":"wifi-identity","declaration-identifier":"com.example.wifi","subject-summary":"Managed Wi-Fi","is-identity":true,"data":"` + data + `"},{"identifier":"root","subject-summary":"Root","is-identity":false,"data":"` + data + `"}]}}},"Errors":[],"FullReport":true}`
	if err := serveStatus(ctx, t, engine, enrolmentID, full); err != nil {
		t.Fatal(err)
	}
	var count int
	var serial, declaration string
	var stored time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) OVER (),serial_number,declaration_identifier,not_after FROM mdm_device_certificates WHERE enrolment_id=$1 AND source='declarative' AND item_key='wifi-identity'`, enrolmentID).Scan(&count, &serial, &declaration, &stored); err != nil {
		t.Fatal(err)
	}
	if serial != "ABC" || declaration != "com.example.wifi" || !stored.Equal(notAfter) {
		t.Fatalf("stored serial=%s declaration=%s not-after=%v", serial, declaration, stored)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"security":{"certificate":{"list":[{"identifier":"root","_removed":true}]}}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_device_certificates WHERE enrolment_id=$1 AND source='declarative'`, enrolmentID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("after removal %d certificates (%v)", count, err)
	}
}

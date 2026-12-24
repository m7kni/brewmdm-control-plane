package declarative

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestIdenticalCertificateReportStampsOnlyConfirmedExpiryEvidence(t *testing.T) {
	t.Parallel()
	ctx, h, engine, enrolmentID := statusEngine(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cert := &x509.Certificate{SerialNumber: big.NewInt(31), NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	report := `{"StatusItems":{"security.certificate.list":[{"identifier":"fixture","subject-summary":"Synthetic certificate","is-identity":false,"data":"` + base64.StdEncoding.EncodeToString(der) + `"}]},"Errors":[]}`
	serve := func(report string) {
		t.Helper()
		if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (id, reportID uuid.UUID) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT receipt.receipt_id, cert.report_id
 FROM mdm_device_certificates cert
 JOIN mdm_device_certificate_expiry_receipts receipt USING (enrolment_id, source, item_key)
 WHERE cert.enrolment_id=$1 AND cert.source='declarative' AND cert.item_key='fixture'`, enrolmentID).Scan(&id, &reportID); err != nil {
			t.Fatalf("no expiry receipt for the confirmed certificate: %v", err)
		}
		return id, reportID
	}

	serve(report)
	first, reportID := read()
	serve(report)
	second, sameReportID := read()
	if second == first || sameReportID != reportID {
		t.Fatalf("identical certificate report must stamp a new receipt without duplicating its report: receipt_changed=%t report_changed=%t", second != first, sameReportID != reportID)
	}

	serve(`{"StatusItems":{},"Errors":[]}`)
	if third, _ := read(); third != second {
		t.Fatal("a report without the certificate refreshed its receipt")
	}
	unconfirmed := strings.Replace(report, `"Errors":[]`, `"Errors":[{"StatusItem":"security.certificate.list"}]`, 1)
	serve(unconfirmed)
	serve(unconfirmed)
	if third, _ := read(); third != second {
		t.Fatal("a contradictory status item with a device error refreshed the receipt")
	}
	removal := `{"StatusItems":{"security.certificate.list":[{"identifier":"fixture","_removed":true}]},"Errors":[]}`
	serve(removal)
	serve(removal)
	assertAbsent := func() {
		t.Helper()
		var rows int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_device_certificates WHERE enrolment_id=$1`, enrolmentID).Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("unconfirmed inventory contains %d certificates: %v", rows, err)
		}
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_device_certificate_expiry_receipts WHERE enrolment_id=$1`, enrolmentID).Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("unconfirmed inventory contains %d expiry receipts: %v", rows, err)
		}
	}
	assertAbsent()

	// Model a certificate row no longer retained while the report cursor is
	// still present. A subsequent content replay must not recreate that row.
	serve(report)
	read()
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_device_certificates WHERE enrolment_id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	serve(report)
	assertAbsent()
}

func TestCertificateExpiryReceiptRequiresCompleteBase64(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cert := &x509.Certificate{SerialNumber: big.NewInt(31), NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	valid := base64.StdEncoding.EncodeToString(der)
	malformed := valid + "!"
	if decoded, err := base64.StdEncoding.Strict().DecodeString(malformed); err == nil || !bytes.Equal(decoded, der) {
		t.Fatal("malformed fixture must return a decode error alongside the complete DER")
	}
	report := func(data string) string {
		return `{"StatusItems":{"security.certificate.list":[{"identifier":"fixture","subject-summary":"Synthetic certificate","is-identity":false,"data":"` + data + `"}]},"Errors":[]}`
	}
	for _, path := range []string{"initial", "identical"} {
		t.Run(path, func(t *testing.T) {
			ctx, h, engine, enrolmentID := statusEngine(t)
			serve := func(data string) {
				t.Helper()
				if err := serveStatus(ctx, t, engine, enrolmentID, report(data)); err != nil {
					t.Fatal(err)
				}
			}
			read := func() (state string, id, positive pgtype.UUID) {
				t.Helper()
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT c.state, r.receipt_id, r.last_positive_receipt_id
 FROM mdm_device_certificates c LEFT JOIN mdm_device_certificate_expiry_receipts r USING (enrolment_id, source, item_key)
 WHERE c.enrolment_id=$1 AND c.source='declarative' AND c.item_key='fixture'`, enrolmentID).Scan(&state, &id, &positive); err != nil {
					t.Fatalf("read certificate inventory and expiry evidence: %v", err)
				}
				return state, id, positive
			}

			serve(valid)
			state, first, positive := read()
			if state != "parsed" || !first.Valid || positive != first {
				t.Fatal("valid initial report did not record its own positive receipt")
			}
			if path == "identical" {
				serve(valid)
				state, next, positive := read()
				if state != "parsed" || !next.Valid || next == first || positive != next {
					t.Fatal("valid identical report did not record a fresh positive receipt")
				}
			}

			serve(malformed)
			if path == "initial" {
				state, id, positive := read()
				if state != "unreadable" || id.Valid || positive.Valid {
					t.Fatalf("malformed initial report: state=%s receipt=%t positive=%t", state, id.Valid, positive.Valid)
				}
				return
			}

			// Model a pre-step row incorrectly parsed from the partial decode.
			// Keep its report provenance, but give it no expiry receipt.
			if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_device_certificate_expiry_receipts WHERE enrolment_id=$1`, enrolmentID); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(der)
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_device_certificates
 SET state='parsed', sha256_fingerprint=$2, serial_number='1F', not_before=$3, not_after=$4
 WHERE enrolment_id=$1 AND source='declarative' AND item_key='fixture'`, enrolmentID, hex.EncodeToString(digest[:]), cert.NotBefore, cert.NotAfter); err != nil {
				t.Fatal(err)
			}
			serve(malformed)
			state, id, positive := read()
			if state != "parsed" || id.Valid || positive.Valid {
				t.Fatalf("malformed identical report must not rewrite legacy inventory or stamp a receipt: state=%s receipt=%t positive=%t", state, id.Valid, positive.Valid)
			}
		})
	}
}

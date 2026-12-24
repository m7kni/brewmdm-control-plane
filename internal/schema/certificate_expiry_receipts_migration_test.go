package schema_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func TestCertificateExpiryReceiptMigration195PreservesHistoricalInventory(t *testing.T) {
	const from = "996947959d81477510971bb66c5b4490c6c14f5b6c726ccdf48d7ba08b5f773b"
	prior, target, _ := savedReceiptStep(t, "195", "194", from)
	ctx := t.Context()
	h := startEmptyParallel(t)
	fpApply(ctx, t, h, prior)
	app, migration := h.ApplicationPool(), h.MigrationPool()
	fixture := fpSeedCustodyAndBindings(ctx, t, h)
	enrolmentID, reportID, generation := fixture.DeviceEnrolmentID, uuid.New(), uuid.New()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{SerialNumber: big.NewInt(31), NotBefore: observed.AddDate(-1, 0, 0), NotAfter: observed.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	items := json.RawMessage(`[{"identifier":"fixture","data":"` + base64.StdEncoding.EncodeToString(der) + `"}]`)
	report := `{"StatusItems":{"security.certificate.list":` + string(items) + `},"Errors":[]}`
	reportDigest, fingerprint := sha256.Sum256([]byte(report)), sha256.Sum256(der)
	mustWrite := func(query string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(`UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=$2`, generation, fixture.DeviceChannel)
	mustWrite(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,received_at,authentication_generation)
 VALUES ($1,$2,$3::jsonb,$4,$5,$6)`, reportID, enrolmentID, report, reportDigest[:], observed, generation)
	mustWrite(`INSERT INTO mdm_device_certificates (enrolment_id,source,item_key,state,serial_number,not_before,not_after,sha256_fingerprint,report_id,observed_at)
 VALUES ($1,'declarative','fixture','parsed','1F',$2,$3,$4,$5,$6)`, enrolmentID, cert.NotBefore, cert.NotAfter, hex.EncodeToString(fingerprint[:]), reportID, observed)
	retained := func() string {
		t.Helper()
		return chainText(ctx, t, app, `SELECT to_jsonb(c)::text FROM mdm_device_certificates c
 WHERE enrolment_id=$1 AND source='declarative' AND item_key='fixture'`, enrolmentID)
	}
	const priorLedger = `SELECT jsonb_agg(to_jsonb(m) ORDER BY id)::text FROM brewmdm_schema_migrations m WHERE id < '195'`
	before, ledger := retained(), chainText(ctx, t, migration, priorLedger)

	fpApply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, 195)
	if chainText(ctx, t, migration, priorLedger) != ledger || retained() != before {
		t.Fatal("195 rewrote the prior migration ledger or historical certificate")
	}
	if got := chainText(ctx, t, app, `SELECT count(*)::text FROM mdm_device_certificate_expiry_receipts`); got != "0" {
		t.Fatalf("195 manufactured historical expiry receipts: %s", got)
	}

	// A fresh arrival must supply its own evidence without rewriting the retained certificate.
	observe := func(at time.Time) uuid.UUID {
		t.Helper()
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := inventory.RefreshDeclarativeCertificateExpiryReceipts(ctx, tx, enrolmentID, reportID, at, []statusfacts.ItemValue{
			{Name: "security.certificate.list", Value: items},
		}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var id, positive uuid.UUID
		var observedAt, positiveAt time.Time
		if err := app.QueryRow(ctx, `SELECT receipt_id,observed_at,last_positive_receipt_id,last_positive_at
 FROM mdm_device_certificate_expiry_receipts WHERE enrolment_id=$1 AND source='declarative' AND item_key='fixture'`, enrolmentID).Scan(&id, &observedAt, &positive, &positiveAt); err != nil {
			t.Fatal(err)
		}
		if id == uuid.Nil || id == reportID || positive != id || !observedAt.Equal(at) || !positiveAt.Equal(at) {
			t.Fatal("accepted arrival did not record its own positive expiry receipt at arrival time")
		}
		return id
	}
	if observe(observed.Add(time.Minute)) == observe(observed.Add(2*time.Minute)) || retained() != before {
		t.Fatal("fresh arrivals reused an expiry receipt or rewrote historical inventory")
	}

	if got := chainText(ctx, t, migration, `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) acl
 WHERE c.oid='public.mdm_device_certificate_expiry_receipts'::regclass AND acl.grantee=0)::text`); got != "false" {
		t.Fatal("PUBLIC has privileges on expiry receipts")
	}
	const table = "mdm_device_certificate_expiry_receipts"
	for _, query := range []string{
		"UPDATE " + table + " SET enrolment_id=enrolment_id",
		"UPDATE " + table + " SET source=source",
		"UPDATE " + table + " SET item_key=item_key",
		"DELETE FROM " + table,
		"TRUNCATE " + table,
	} {
		_, err := app.Exec(ctx, query)
		expectChainRefusal(t, err, "42501")
	}
	for _, pool := range []*pgxpool.Pool{h.DeliveryPool(), h.AssetPool(), h.ReceiptMaintenancePool()} {
		_, err := pool.Exec(ctx, "SELECT receipt_id FROM "+table)
		expectChainRefusal(t, err, "42501")
	}
}

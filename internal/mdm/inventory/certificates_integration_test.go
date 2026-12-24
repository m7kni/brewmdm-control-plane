package inventory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type storedCertificate struct {
	source, key, state                           string
	commonName, serial, fingerprint, declaration *string
	notAfter                                     *time.Time
	identity                                     *bool
}

func storedCertificates(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID) map[string]storedCertificate {
	t.Helper()
	rows, err := h.ApplicationPool().Query(ctx, `SELECT source,item_key,state,common_name,serial_number,sha256_fingerprint,declaration_identifier,not_after,is_identity FROM mdm_device_certificates WHERE enrolment_id=$1`, enrolment)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	result := map[string]storedCertificate{}
	for rows.Next() {
		var c storedCertificate
		if err := rows.Scan(&c.source, &c.key, &c.state, &c.commonName, &c.serial, &c.fingerprint, &c.declaration, &c.notAfter, &c.identity); err != nil {
			t.Fatal(err)
		}
		result[c.source+"/"+c.key] = c
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return result
}

func seedCertificateEnrolment(ctx context.Context, t *testing.T, h *testdb.Harness, name, platform, kind string, enabled bool, rights int64) uuid.UUID {
	t.Helper()
	family, os := map[string]string{"macos": "Mac", "ios": "iPhone"}[platform], map[string]string{"macos": "macOS", "ios": "iOS"}[platform]
	id := uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,$2,$3,$4,'26.0',gen_random_uuid())`, []any{name, platform, family, os}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,$3,$4,CASE WHEN $4 THEN 1 ELSE 0 END,CASE WHEN $4 THEN 'topic' END,CASE WHEN $4 THEN 'magic' END,CASE WHEN $4 THEN 'aa' END,true)`, []any{id, name, kind, enabled}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, []any{id, rights}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// currentReport stores a status report of the enrolment's current
// authentication generation, as declarative ingest does before it records
// the report's certificates.
func currentReport(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
VALUES ($1::uuid,$2::uuid,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(md5($1::uuid::text)||md5($2::uuid::text),'hex'),
 (SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2::uuid))`, id, enrolment); err != nil {
		t.Fatal(err)
	}
	return id
}

func inTx(ctx context.Context, t *testing.T, h *testdb.Harness, action func(pgx.Tx) error) {
	t.Helper()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := action(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// #1597 AC1, AC5: Apple's CertificateList example is stored as one parsed
// and one unreadable certificate, and the next reply replaces the list.
// Declarative full reports replace their own rows only, and an incremental
// report updates and removes exactly the identifiers it names.
func TestDeviceCertificatesAreRecordedPerSource(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	enrolment := seedCertificateEnrolment(ctx, t, h, "certificate-mac", "macos", "device", true, 8191)
	command := func() uuid.UUID {
		id := uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'CertificateList','command',clock_timestamp()+interval '1 hour')`, id, uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	observed := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	inTx(ctx, t, h, func(tx pgx.Tx) error {
		return RecordCertificateList(ctx, tx, enrolment, command(), observed, readAppleCertificateList(t))
	})
	stored := storedCertificates(ctx, t, h, enrolment)
	root, identity := stored["certificate-list/0"], stored["certificate-list/1"]
	if len(stored) != 2 || root.state != CertificateParsed || text(root.serial) != "B595753266B3A50E" || root.notAfter == nil ||
		!root.notAfter.Equal(time.Date(2029, 4, 28, 7, 14, 31, 0, time.UTC)) || root.identity == nil || *root.identity {
		t.Fatalf("stored root %+v (all %v)", root, stored)
	}
	if identity.state != CertificateUnreadable || text(identity.commonName) != "Device Certificate" || identity.fingerprint == nil || identity.identity == nil || !*identity.identity {
		t.Fatalf("stored unreadable identity %+v", identity)
	}

	wifi := base64.StdEncoding.EncodeToString(constructedCertificate(t, "Wi-Fi", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)))
	vpn := base64.StdEncoding.EncodeToString(constructedCertificate(t, "VPN", time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)))
	report := func(full bool, value string) {
		inTx(ctx, t, h, func(tx pgx.Tx) error {
			return RecordDeclarativeReport(ctx, tx, enrolment, currentReport(ctx, t, h, enrolment), observed, []statusfacts.ItemValue{
				{Name: "device.operating-system.version", Value: json.RawMessage(`"26.0"`)},
				{Name: "security.certificate.list", Value: json.RawMessage(value)},
			}, full)
		})
	}
	report(true, `[{"identifier":"wifi","declaration-identifier":"com.example.wifi","subject-summary":"Wi-Fi","is-identity":true,"data":"`+wifi+`"},{"identifier":"vpn","subject-summary":"VPN","is-identity":true,"data":"`+vpn+`"}]`)
	stored = storedCertificates(ctx, t, h, enrolment)
	if len(stored) != 4 || stored["declarative/wifi"].state != CertificateParsed || text(stored["declarative/wifi"].declaration) != "com.example.wifi" {
		t.Fatalf("after full report %v", stored)
	}
	// Incremental: VPN removed, Wi-Fi replaced by an unreadable element.
	report(false, `[{"identifier":"vpn","_removed":true},{"identifier":"wifi","subject-summary":"Wi-Fi","is-identity":true,"data":"AQ=="}]`)
	stored = storedCertificates(ctx, t, h, enrolment)
	if _, present := stored["declarative/vpn"]; present || len(stored) != 3 || stored["declarative/wifi"].state != CertificateUnreadable {
		t.Fatalf("after incremental report %v", stored)
	}
	// The device's error for the item, or a report without it, changes nothing.
	inTx(ctx, t, h, func(tx pgx.Tx) error {
		return RecordDeclarativeReport(ctx, tx, enrolment, currentReport(ctx, t, h, enrolment), observed, []statusfacts.ItemValue{{Name: "security.certificate.list", Value: nil}}, true)
	})
	if got := storedCertificates(ctx, t, h, enrolment); len(got) != 3 {
		t.Fatalf("an item error changed the record: %v", got)
	}
	// A later CertificateList reply replaces only its own source.
	inTx(ctx, t, h, func(tx pgx.Tx) error {
		return RecordCertificateList(ctx, tx, enrolment, command(), observed, []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CertificateList</key><array></array></dict></plist>`))
	})
	stored = storedCertificates(ctx, t, h, enrolment)
	if len(stored) != 1 || stored["declarative/wifi"].state != CertificateUnreadable {
		t.Fatalf("after an empty CertificateList %v", stored)
	}
}

// #1597 AC3: a Mac, iPhone or iPad enrolment with AllowInspection is asked
// for its certificates once per cadence; a profile carrying a certificate
// makes it due at once; no right, a disabled enrolment or an open request
// schedules nothing.
func TestCertificateInventorySweep(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	ids := map[string]uuid.UUID{
		"mac":                  seedCertificateEnrolment(ctx, t, h, "mac", "macos", "device", true, 8191),
		"iphone":               seedCertificateEnrolment(ctx, t, h, "iphone", "ios", "device", true, 8191),
		"user-enrolled-iphone": seedCertificateEnrolment(ctx, t, h, "user-enrolled-iphone", "ios", "user-enrollment-device", true, 8191),
		"mac-without-right":    seedCertificateEnrolment(ctx, t, h, "mac-without-right", "macos", "device", true, 8190),
		"disabled-mac":         seedCertificateEnrolment(ctx, t, h, "disabled-mac", "macos", "device", false, 8191),
	}
	queued := func(name string) int {
		t.Helper()
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='CertificateList'`, ids[name]).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	now := time.Now().UTC()
	if count, err := SweepCertificateInventory(ctx, h.ApplicationPool(), now, 0); err != nil || count != 3 {
		t.Fatalf("first sweep queued %d: %v", count, err)
	}
	for name, want := range map[string]int{"mac": 1, "iphone": 1, "user-enrolled-iphone": 1, "mac-without-right": 0, "disabled-mac": 0} {
		if got := queued(name); got != want {
			t.Errorf("%s has %d requests, want %d", name, got, want)
		}
	}
	if count, err := SweepCertificateInventory(ctx, h.ApplicationPool(), now.Add(time.Minute), 0); err != nil || count != 0 {
		t.Fatalf("open requests doubled: %d %v", count, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET state='acknowledged'`); err != nil {
		t.Fatal(err)
	}
	if count, err := SweepCertificateInventory(ctx, h.ApplicationPool(), now.Add(time.Hour), 0); err != nil || count != 0 {
		t.Fatalf("sweep inside the cadence queued %d: %v", count, err)
	}
	// A certificate profile installed on the Mac after its last request.
	inTx(ctx, t, h, func(tx pgx.Tx) error { return RequestCertificateInventory(ctx, tx, ids["mac"], time.Now().UTC()) })
	if count, err := SweepCertificateInventory(ctx, h.ApplicationPool(), now.Add(time.Hour), 0); err != nil || count != 1 || queued("mac") != 2 {
		t.Fatalf("certificate profile install did not make the Mac due: %d %v", count, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET state='acknowledged'`); err != nil {
		t.Fatal(err)
	}
	if count, err := SweepCertificateInventory(ctx, h.ApplicationPool(), now.Add(2*time.Hour), 0); err != nil || count != 0 {
		t.Fatalf("an answered install request was asked again: %d %v", count, err)
	}
	// The caller's interval wins over the shipped cadence.
	if count, err := SweepCertificateInventory(ctx, h.ApplicationPool(), now.Add(3*time.Hour), time.Hour); err != nil || count != 3 {
		t.Fatalf("a one-hour interval queued %d: %v", count, err)
	}
	if count, err := SweepCertificateInventory(ctx, h.ApplicationPool(), now.Add(CertificateListCadence()+2*time.Hour), 0); err != nil || count != 0 {
		t.Fatalf("open requests doubled after the cadence: %d %v", count, err)
	}
}

// Codex review of #1597: the enrolment UUID survives reauthentication, so
// declarative certificates a previous authentication generation reported are
// dropped when the next report is applied and never counted against the bound.
func TestDeclarativeCertificatesOfAPreviousGenerationAreDropped(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	enrolment := seedCertificateEnrolment(ctx, t, h, "reauthenticated-mac", "macos", "device", true, 8191)
	report := func(value string) {
		inTx(ctx, t, h, func(tx pgx.Tx) error {
			return RecordDeclarativeReport(ctx, tx, enrolment, currentReport(ctx, t, h, enrolment), time.Now().UTC(), []statusfacts.ItemValue{{Name: "security.certificate.list", Value: json.RawMessage(value)}}, false)
		})
	}
	report(`[{"identifier":"old-identity","subject-summary":"Old","is-identity":true,"data":"AQ=="}]`)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='reauthenticated-mac'`); err != nil {
		t.Fatal(err)
	}
	report(`[{"identifier":"new-identity","subject-summary":"New","is-identity":true,"data":"AQ=="}]`)
	stored := storedCertificates(ctx, t, h, enrolment)
	if _, kept := stored["declarative/old-identity"]; kept || len(stored) != 1 {
		t.Fatalf("after reauthentication %v", stored)
	}
}

package deviceread

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestFleetCertificatesReadCurrentMaskedReceipts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "synthetic-fleet-certs")
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "example.fixture", UUID: uuid.NewString()}, 1)
	if err != nil {
		t.Fatal(err)
	}
	registry := runtimesettings.NewRegistry()
	threshold := runtimesettings.RegisterFleetCertificateExpiryThreshold(registry)
	settings := runtimesettings.NewStore(h.ApplicationPool(), registry)
	limits := adminapi.Limits{PageItems: 1, CursorUTF8Bytes: 256, ResponseBytes: 4096}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	var now time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	report := currentStatusReport(ctx, t, h, mac.enrolment)
	command := uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'CertificateList','command',$3)`, command, uuid.NewString(), now.Add(time.Hour))
	acknowledgeCertificateList(ctx, t, h, mac.enrolment, command)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, mac.enrolment, mdmschema.AppleAccessRightBits["AllowInspection"])
	nameCommand := uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation','command',$3)`, nameCommand, uuid.NewString(), now.Add(time.Hour))
	acknowledgeCertificateList(ctx, t, h, mac.enrolment, nameCommand)
	exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
 VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/DeviceName','"Fixture Mac"',$3)`, mac.enrolment, nameCommand, now)
	const issuer, profile = `O=synthetic-private-org\,CN=synthetic-decoy,CN=Fixture CA\, West`, "synthetic-declaration-identifier"
	add := func(key, source, fingerprint string, commandID, reportID *uuid.UUID, declaration *string, expiry, observed time.Time, receipt bool) {
		t.Helper()
		exec(`INSERT INTO mdm_device_certificates
 (enrolment_id,source,item_key,state,common_name,subject,issuer,serial_number,not_before,not_after,sha256_fingerprint,declaration_identifier,command_id,report_id,observed_at)
 VALUES($1,$2,$3,'parsed','synthetic-private-name','CN=Fixture leaf,O=synthetic-private-subject',$4,'CAFE',$5,$6,$7,$8,$9,$10,$11)`,
			mac.enrolment, source, key, issuer, now.Add(-24*time.Hour), expiry, fingerprint, declaration, commandID, reportID, observed)
		if receipt {
			exec(`INSERT INTO mdm_device_certificate_expiry_receipts(enrolment_id,source,item_key,receipt_id,observed_at,last_positive_receipt_id,last_positive_at)
 VALUES($1,$2,$3,$4,$5,$4,$5)`, mac.enrolment, source, key, uuid.New(), observed)
		}
	}
	declaration := profile
	firstFingerprint, secondFingerprint := strings.Repeat("a", 64), strings.Repeat("b", 64)
	firstExpiry, secondExpiry := now.Add(4*24*time.Hour), now.Add(15*24*time.Hour)
	firstObservation := now.Add(-2 * time.Hour)
	add("attributed", "declarative", firstFingerprint, nil, &report, &declaration, firstExpiry, firstObservation, true)
	add("duplicate", "certificate-list", firstFingerprint, &command, nil, nil, firstExpiry, now.Add(-time.Hour), true)
	add("list-only", "certificate-list", secondFingerprint, &command, nil, nil, secondExpiry, now, true)
	add("no-receipt", "declarative", strings.Repeat("c", 64), nil, &report, &declaration, now.Add(24*time.Hour), now, false)
	add("future-receipt", "declarative", strings.Repeat("d", 64), nil, &report, &declaration, now.Add(2*24*time.Hour), now.Add(time.Hour), true)
	read := func(filter FleetCertificateFilter) FleetCertificatePage {
		t.Helper()
		page, err := service.FleetCertificates(ctx, browser, filter, limits, settings, threshold)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	first := read(FleetCertificateFilter{})
	if first.ThresholdDays != 30 || len(first.Items) != 1 || first.NextCursor == nil {
		t.Fatalf("default fleet page: %+v", first)
	}
	item := first.Items[0]
	issuerRef := fmt.Sprintf("%x", sha256.Sum256([]byte("brewmdm:certificate-issuer:"+issuer)))
	profileRef := fmt.Sprintf("%x", sha256.Sum256([]byte("brewmdm:certificate-profile:"+profile)))
	if item.EnrolmentID != mac.enrolment || item.Fingerprint != firstFingerprint || item.Issuer == nil || *item.Issuer != issuerRef ||
		item.Profile == nil || *item.Profile != profileRef || item.State != "expiring" || !item.ExpiresAt.Equal(firstExpiry) ||
		!item.ObservedAt.Equal(firstObservation) || item.ExpiresAt.Location() != time.UTC || item.ObservedAt.Location() != time.UTC {
		t.Fatalf("first row did not use attributed current receipt: %+v", item)
	}
	if item.DeviceName == nil || *item.DeviceName != "Fixture Mac" || item.SubjectCN == nil || *item.SubjectCN != "Fixture leaf" || item.IssuerCN == nil || *item.IssuerCN != "Fixture CA, West" {
		t.Fatalf("friendly labels not taken from the current records: %+v", item)
	}
	second := read(FleetCertificateFilter{Cursor: *first.NextCursor})
	if len(second.Items) != 1 || second.NextCursor != nil || second.Items[0].Fingerprint != secondFingerprint || second.Items[0].Profile != nil || second.Items[0].State != "expiring" {
		t.Fatalf("continuation must skip the duplicate: %+v", second)
	}
	body, err := json.Marshal(first)
	if err != nil || strings.Contains(string(body), "synthetic-") || strings.Contains(string(body), `"CAFE"`) {
		t.Fatalf("private values left the projection: %s (%v)", body, err)
	}
	operator, operationSession := uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, operator)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',sha256(uuid_send($1)),sha256(uuid_send($2)),$3,$3,$4,$5)`, operationSession, operator, now, now.Add(time.Hour), now.Add(2*time.Hour))
	testdb.SignIn(ctx, t, h.MigrationPool(), operationSession)
	exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=$3 WHERE user_id=$1`, operator, actor, now)
	scoped := auth.Session{ID: operationSession.String(), UserID: operator.String(), Scope: authz.GeneralSession}
	masked, err := service.FleetCertificates(ctx, scoped, FleetCertificateFilter{Issuer: issuerRef}, limits, settings, threshold)
	if err != nil || len(masked.Items) != 1 || masked.Items[0].SubjectCN != nil || masked.Items[0].IssuerCN != nil || masked.Items[0].Issuer == nil || *masked.Items[0].Issuer != issuerRef {
		t.Fatalf("out-of-scope certificate labels must stay masked without changing the digest filter: %+v (%v)", masked, err)
	}
	if _, err := settings.Update(ctx, browser, "mdm.inventory.certificateExpiryThresholdDays", json.RawMessage(`10`), 0); err != nil {
		t.Fatal(err)
	}
	if got := read(FleetCertificateFilter{State: "expiring", Issuer: issuerRef, Profile: profileRef}); got.ThresholdDays != 10 || len(got.Items) != 1 || got.Items[0].Fingerprint != firstFingerprint || got.NextCursor != nil {
		t.Fatalf("combined filters must apply before paging: %+v", got)
	}
	if got := read(FleetCertificateFilter{State: "valid", Issuer: issuerRef}); len(got.Items) != 1 || got.Items[0].Fingerprint != secondFingerprint || got.NextCursor != nil {
		t.Fatalf("saved threshold did not change classification: %+v", got)
	}
	if got := read(FleetCertificateFilter{State: "valid", Issuer: issuerRef, Profile: profileRef}); got.Items == nil || len(got.Items) != 0 || got.NextCursor != nil {
		t.Fatalf("a missing profile must not match the selected reference: %+v", got)
	}
	exec(`DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, mac.enrolment)
	if got := read(FleetCertificateFilter{}); len(got.Items) != 1 || got.Items[0].Fingerprint != firstFingerprint || got.NextCursor != nil {
		t.Fatalf("removing inspection must remove CertificateList only: %+v", got)
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, mac.channel)
	if got := read(FleetCertificateFilter{}); len(got.Items) != 0 || got.NextCursor != nil {
		t.Fatalf("the earlier generation still appears: %+v", got)
	}
	delegated := browser
	delegated.ReadGrant = &auth.ReadGrant{}
	if _, err := service.FleetCertificates(ctx, delegated, FleetCertificateFilter{}, limits, settings, threshold); !errors.Is(err, ErrForbidden) {
		t.Fatalf("delegated fleet read accepted: %v", err)
	}
	exec(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, session)
	if _, err := service.FleetCertificates(ctx, browser, FleetCertificateFilter{}, limits, settings, threshold); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked session still authorised: %v", err)
	}
}

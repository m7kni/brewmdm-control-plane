package deviceread

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// acknowledgeCertificateList leaves the queue entry and result an
// acknowledged CertificateList leaves behind on the enrolment's queue.
func acknowledgeCertificateList(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment, command uuid.UUID) {
	t.Helper()
	queue := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue (id,enrolment_id,command_id,queue_position,state) VALUES ($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'acknowledged')`, queue, enrolment, command); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_command_results (queue_id,enrolment_id,command_id,status,raw_payload) VALUES ($1,$2,$3,'Acknowledged','result')`, queue, enrolment, command); err != nil {
		t.Fatal(err)
	}
}

// currentStatusReport stores a status report of the enrolment's current
// authentication generation.
func currentStatusReport(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
VALUES ($1::uuid,$2::uuid,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(md5($1::uuid::text)||md5($2::uuid::text),'hex'),
 (SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2::uuid))`, id, enrolment); err != nil {
		t.Fatal(err)
	}
	return id
}

// Codex review of #1597 (AGENT-NOTES "MDM authentication-generation
// evidence"): the enrolment UUID survives reauthentication, so the read shows
// only certificates the current generation reported: declarative rows of a
// current-generation report, and CertificateList rows of a command still
// acknowledged on the queue Authenticate clears.
func TestEnrolmentCertificatesShowOnlyTheCurrentGeneration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "mac-reauthenticated")
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	read := func() EnrolmentCertificates {
		t.Helper()
		detail, err := service.Enrolment(ctx, browser, mac.enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		return detail.Certificates
	}
	declarative := func(key string) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_device_certificates (enrolment_id,source,item_key,state,common_name,report_id,observed_at) VALUES ($1,'declarative',$2,'unreadable',$2,$3,clock_timestamp())`, mac.enrolment, key, currentStatusReport(ctx, t, h, mac.enrolment)); err != nil {
			t.Fatal(err)
		}
	}
	// Generation 1: one declarative and one CertificateList certificate.
	declarative("generation-1-declarative")
	command := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,'CertificateList','command',clock_timestamp()+interval '1 hour')`, command, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	acknowledgeCertificateList(ctx, t, h, mac.enrolment, command)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_device_certificates (enrolment_id,source,item_key,state,common_name,command_id,observed_at) VALUES ($1,'certificate-list','0','unreadable','generation-1-list',$2,clock_timestamp())`, mac.enrolment, command); err != nil {
		t.Fatal(err)
	}
	if first := read(); first.Status != "observed" || len(first.Items) != 2 {
		t.Fatalf("generation 1: %+v", first)
	}
	// Authenticate rotates the generation and clears the queue.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, mac.channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	if after := read(); after.Status != "unavailable" || len(after.Items) != 0 {
		t.Fatalf("after reauthentication, generation 2 reported nothing: %+v", after)
	}
	declarative("generation-2-declarative")
	second := read()
	if second.Status != "observed" || len(second.Items) != 1 || second.Items[0].Identifier != "generation-2-declarative" {
		t.Fatalf("generation 2: %+v", second)
	}
}

// #1675 AC1-AC3: a current-generation declarative certificate report is
// observed even when it leaves no rows (an empty first report, or an
// incremental report removing the last certificate); a report of an earlier
// generation, or one without the item or carrying its error, does not count.
func TestEnrolmentCertificatesEmptyDeclarativeReportIsObserved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "mac-empty-certificate-report")
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	read := func() EnrolmentCertificates {
		t.Helper()
		detail, err := service.Enrolment(ctx, browser, mac.enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		return detail.Certificates
	}
	report := func(stale bool, body string) {
		t.Helper()
		id := uuid.New()
		generation := `(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2::uuid)`
		if stale {
			generation = `gen_random_uuid()`
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
VALUES ($1::uuid,$2::uuid,$3::jsonb,decode(md5($1::uuid::text)||md5($2::uuid::text),'hex'),`+generation+`)`, id, mac.enrolment, body); err != nil {
			t.Fatal(err)
		}
	}
	assertUnavailable := func(label string) {
		t.Helper()
		if got := read(); got.Status != "unavailable" || len(got.Items) != 0 {
			t.Fatalf("%s: %+v", label, got)
		}
	}
	assertUnavailable("no report")
	// AC2/AC3: a stale-generation report, a report without the item and one
	// carrying the device's error for it are not a current certificate report.
	report(true, `{"Errors":[],"StatusItems":{"security.certificate.list":[]}}`)
	assertUnavailable("stale generation")
	report(false, `{"Errors":[],"StatusItems":{"device.operating-system.version":"26.0"}}`)
	assertUnavailable("report without the item")
	report(false, `{"Errors":[{"StatusItem":"security.certificate.list"}],"StatusItems":{"security.certificate.list":[]}}`)
	assertUnavailable("item error")
	// A malformed item is one RecordDeclarativeCertificates ignores, so it
	// is no report: duplicate identifiers, a non-object element, a mistyped field.
	for label, item := range map[string]string{
		"duplicate identifiers": `[{"identifier":"a"},{"identifier":"a","_removed":true}]`,
		"non-object element":    `["a"]`,
		"missing identifier":    `[{"subject-summary":"x"}]`,
		"mistyped field":        `[{"identifier":"a","data":5}]`,
		"mistyped removal":      `[{"identifier":"a","_removed":"yes"}]`,
	} {
		report(false, `{"Errors":[],"StatusItems":{"security.certificate.list":`+item+`}}`)
		assertUnavailable(label)
	}
	// AC1: an empty first report is observed with an empty list.
	report(false, `{"FullReport":true,"Errors":[],"StatusItems":{"security":{"certificate":{"list":[]}}}}`)
	if got := read(); got.Status != "observed" || got.EvaluatedAt == nil || got.Items == nil || len(got.Items) != 0 {
		t.Fatalf("empty first report: %+v", got)
	}
}

// #1675 AC1/AC3: the incremental report that removes the last declarative
// certificate leaves no rows and still reads as observed, in the flat encoding.
func TestEnrolmentCertificatesRemovingTheLastDeclarativeCertificateIsObserved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "mac-last-certificate-removed")
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	detail, err := service.Enrolment(ctx, browser, mac.enrolment.String())
	if err != nil || detail.Certificates.Status != "unavailable" {
		t.Fatalf("before: %v %+v", err, detail.Certificates)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
SELECT gen_random_uuid(),$1::uuid,'{"Errors":[],"StatusItems":{"security.certificate.list":[{"identifier":"wifi","_removed":true}]}}'::jsonb,
 decode(md5('removal'),'hex')||decode(md5('removal2'),'hex'),device.authentication_generation
FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$1::uuid`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	detail, err = service.Enrolment(ctx, browser, mac.enrolment.String())
	if err != nil || detail.Certificates.Status != "observed" || len(detail.Certificates.Items) != 0 {
		t.Fatalf("after removal: %v %+v", err, detail.Certificates)
	}
}

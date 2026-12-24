package appsbooks

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type ledgerFixture struct {
	h    *testdb.Harness
	ctx  context.Context
	unit Unit
	uid  uuid.UUID
}

func newLedgerFixture(t *testing.T) ledgerFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		raw, err := os.ReadFile("../../../db/schema/" + name) // #nosec G304 -- Names are globbed directly from the repository schema directory.
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	unit := fixtureUnit()
	f := ledgerFixture{h, ctx, unit, uuid.MustParse(unit.ID)}
	if err = f.tx(func(tx pgx.Tx) error { return RegisterUnitTx(ctx, tx, unit) }); err != nil {
		t.Fatal(err)
	}
	return f
}
func (f ledgerFixture) tx(fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(f.ctx, f.h.ApplicationPool(), fn)
}
func (f ledgerFixture) licence(a Assignment) (Licence, error) {
	var l Licence
	err := f.tx(func(tx pgx.Tx) error { var err error; l, err = ReadLicenceTx(f.ctx, tx, f.uid, a); return err })
	return l, err
}
func (f ledgerFixture) prepare(t *testing.T, operation Operation, event string, assignments []Assignment) uuid.UUID {
	t.Helper()
	job := uuid.New()
	if err := f.tx(func(tx pgx.Tx) error { return PrepareTx(f.ctx, tx, f.uid, job, operation, assignments) }); err != nil {
		t.Fatal(err)
	}
	response := struct {
		Event string  `json:"eventId"`
		UID   string  `json:"uId"`
		Mdm   MdmInfo `json:"mdmInfo"`
	}{event, f.unit.UID, f.unit.MdmInfo}
	raw, _ := json.Marshal(response)
	if err := f.tx(func(tx pgx.Tx) error { return RecordAcceptedTx(f.ctx, tx, f.uid, job, raw) }); err != nil {
		t.Fatal(err)
	}
	return job
}
func TestAsyncLedgerIncrementalDedupGraceAndReassignment(t *testing.T) {
	t.Parallel()
	f := newLedgerFixture(t)
	a := Assignment{"123456", "STDQ", "fixture-serial-1"}
	b := Assignment{"123456", "STDQ", "fixture-serial-2"}
	job := f.prepare(t, Associate, "fixture-event-associate", []Assignment{a, b})
	if _, err := f.licence(a); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("initial 200 authorized delivery: %v", err)
	}
	if err := f.tx(func(tx pgx.Tx) error { return PrepareTx(f.ctx, tx, f.uid, uuid.New(), Disassociate, []Assignment{a}) }); !errors.Is(err, ErrConflict) {
		t.Fatal("overlapping in-flight job accepted")
	}
	body := fixture(t, "notification.json")
	secret := []byte("constructed-webhook-secret")
	apply := func(raw []byte) error {
		return f.tx(func(tx pgx.Tx) error {
			if _, err := tx.Exec(f.ctx, `SET LOCAL TIME ZONE 'Europe/London'`); err != nil {
				return err
			}
			return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, raw)
		})
	}
	if err := f.tx(func(tx pgx.Tx) error { return ApplyNotificationTx(f.ctx, tx, f.uid, []byte("wrong"), secret, body) }); !errors.Is(err, ErrOwnership) {
		t.Fatal("unauthenticated webhook accepted")
	}
	if err := apply(body); err != nil {
		t.Fatal(err)
	}
	l, err := f.licence(a)
	if err != nil || !l.Assigned {
		t.Fatalf("successful assignment absent: %+v %v", l, err)
	}
	if _, err := f.licence(b); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("incremental batch authorized unrelated serial")
	}
	var state string
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state FROM mdm_apps_books_jobs WHERE id=$1`, job).Scan(&state); err != nil || state != "pending" {
		t.Fatalf("partial event completed: %s %v", state, err)
	}
	if err = apply(body); err != nil {
		t.Fatal(err)
	}
	same, err := f.licence(a)
	if err != nil || !same.ConfirmedAt.Equal(l.ConfirmedAt) {
		t.Fatal("duplicate notification reapplied effects")
	}
	var notice Notification
	if json.Unmarshal(body, &notice) != nil {
		t.Fatal("invalid fixture")
	}
	notice.Notification.Assignments = []Assignment{b}
	changed, _ := json.Marshal(notice)
	if err = apply(changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed notification ID payload accepted")
	}
	notice.ID = "fixture-notification-2"
	changed, _ = json.Marshal(notice)
	if err = apply(changed); err != nil {
		t.Fatal(err)
	}
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state FROM mdm_apps_books_jobs WHERE id=$1`, job).Scan(&state); err != nil || state != "complete" {
		t.Fatalf("full event incomplete: %s %v", state, err)
	}
	f.prepare(t, Disassociate, "fixture-event-disassociate", []Assignment{a})
	notice.ID = "fixture-disassociate-notice"
	notice.Notification.EventID = "fixture-event-disassociate"
	notice.Notification.Type = Disassociate
	notice.Notification.Assignments = []Assignment{a}
	changed, _ = json.Marshal(notice)
	if err = apply(changed); err != nil {
		t.Fatal(err)
	}
	l, err = f.licence(a)
	if err != nil || l.Assigned || l.UnassignedAt == nil || l.GraceUntil == nil {
		t.Fatalf("unassignment absent: %+v %v", l, err)
	}
	if l.GraceUntil.Sub(*l.UnassignedAt) != 30*24*time.Hour || l.StateAt(l.GraceUntil.Add(-time.Nanosecond)) != "unassigned-grace-uncertain" || l.StateAt(*l.GraceUntil) != "unassigned-unusable" {
		t.Fatal("30-day grace not represented")
	}
	// A new notification ID for an old event cannot move the grace boundary.
	original := *l.GraceUntil
	notice.ID = "fixture-disassociate-repeat"
	changed, _ = json.Marshal(notice)
	if err = apply(changed); err != nil {
		t.Fatal(err)
	}
	l, err = f.licence(a)
	if err != nil || !l.GraceUntil.Equal(original) {
		t.Fatal("redelivery extended grace")
	}
	f.prepare(t, Associate, "fixture-event-reassign", []Assignment{a})
	status, _ := json.Marshal(map[string]any{"mdmInfo": f.unit.MdmInfo, "uId": f.unit.UID, "eventStatus": "COMPLETE", "eventType": "ASSOCIATE", "numCompleted": 1, "numRequested": 1})
	if err = f.tx(func(tx pgx.Tx) error { return ApplyStatusTx(f.ctx, tx, f.uid, "fixture-event-reassign", status) }); err != nil {
		t.Fatal(err)
	}
	l, err = f.licence(a)
	if err != nil || !l.Assigned || l.GraceUntil != nil || l.UnassignedAt != nil {
		t.Fatal("reassignment retained stale reclamation state")
	}
	// Replay a terminal historical event after reassignment: it must not revoke it.
	notice.ID = "fixture-old-event-late"
	changed, _ = json.Marshal(notice)
	if err = apply(changed); err != nil {
		t.Fatal(err)
	}
	l, err = f.licence(a)
	if err != nil || !l.Assigned {
		t.Fatal("old event reversed a new assignment")
	}
}
func TestLedgerOwnedResponsesAndStatusFailureRefuseDelivery(t *testing.T) {
	t.Parallel()
	f := newLedgerFixture(t)
	a := Assignment{"123456", "STDQ", "fixture-serial-1"}
	job := uuid.New()
	if err := f.tx(func(tx pgx.Tx) error { return PrepareTx(f.ctx, tx, f.uid, job, Associate, []Assignment{a}) }); err != nil {
		t.Fatal(err)
	}
	rival := fixtureUnit()
	rival.MdmInfo.ID = "rival"
	raw, _ := json.Marshal(map[string]any{"mdmInfo": rival.MdmInfo, "uId": f.unit.UID, "eventId": "fixture-rival"})
	if err := f.tx(func(tx pgx.Tx) error { return RecordAcceptedTx(f.ctx, tx, f.uid, job, raw) }); !errors.Is(err, ErrOwnership) {
		t.Fatal("rival accepted response retained")
	}
	if err := f.tx(func(tx pgx.Tx) error { return RecordAcceptedTx(f.ctx, tx, f.uid, job, fixture(t, "accepted.json")) }); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"PENDING", "FAILED"} {
		status, _ := json.Marshal(map[string]any{"mdmInfo": f.unit.MdmInfo, "uId": f.unit.UID, "eventStatus": state, "eventType": "ASSOCIATE", "numCompleted": 0, "numRequested": 1})
		if err := f.tx(func(tx pgx.Tx) error { return ApplyStatusTx(f.ctx, tx, f.uid, "fixture-event-associate", status) }); err != nil {
			t.Fatal(err)
		}
		if _, err := f.licence(a); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("%s authorized delivery", state)
		}
	}
}
func TestOwnershipClaimAndDedupDigestAreReadOnlyToApplicationRole(t *testing.T) {
	t.Parallel()
	f := newLedgerFixture(t)
	for _, query := range []string{
		`UPDATE mdm_apps_books_units SET mdm_info=mdm_info WHERE id=$1`,
		`UPDATE mdm_apps_books_units SET library_uid=library_uid WHERE id=$1`,
		`UPDATE mdm_apps_books_notifications SET body_sha256=body_sha256 WHERE unit_id=$1`,
	} {
		_, err := f.h.ApplicationPool().Exec(f.ctx, query, f.uid)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("application can rewrite immutable ownership/dedup data: %v", err)
		}
	}
}

func TestPreparedReleaseRetainsHistoryWithoutReleasingAcceptedEvents(t *testing.T) {
	t.Parallel()
	f := newLedgerFixture(t)
	a := Assignment{"123456", "STDQ", "fixture-serial-1"}
	job := uuid.New()
	if err := f.tx(func(tx pgx.Tx) error { return PrepareTx(f.ctx, tx, f.uid, job, Disassociate, []Assignment{a}) }); err != nil {
		t.Fatal(err)
	}
	if err := f.tx(func(tx pgx.Tx) error { return ReleasePreparedTx(f.ctx, tx, f.uid, job, "") }); !errors.Is(err, ErrInvalid) {
		t.Fatal("unproven release reason accepted")
	}
	if err := f.tx(func(tx pgx.Tx) error { return ReleasePreparedTx(f.ctx, tx, f.uid, job, NotSent) }); err != nil {
		t.Fatalf("definitely unsent job cannot be released: %v", err)
	}
	if err := f.tx(func(tx pgx.Tx) error { return ReleasePreparedTx(f.ctx, tx, f.uid, job, NotSent) }); err != nil {
		t.Fatal(err)
	}
	var kept bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state='abandoned' AND release_reason='not-sent' AND event_id IS NULL AND accepted_at IS NULL AND completed_at IS NOT NULL FROM mdm_apps_books_jobs WHERE id=$1`, job).Scan(&kept); err != nil || !kept {
		t.Fatalf("release lost original job history: %v", err)
	}
	accepted := f.prepare(t, Associate, "fixture-event-associate", []Assignment{a})
	if err := f.tx(func(tx pgx.Tx) error { return ReleasePreparedTx(f.ctx, tx, f.uid, accepted, Rejected) }); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted event was released")
	}
	if _, err := f.licence(a); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("release manufactured assignment authority")
	}
}

func TestFailedDisassociationCannotRetainOldLicenceAuthority(t *testing.T) {
	t.Parallel()
	f := newLedgerFixture(t)
	a := Assignment{"123456", "STDQ", "fixture-serial-1"}
	complete := func(event string, operation Operation, state string, completed int) error {
		raw, _ := json.Marshal(map[string]any{"mdmInfo": f.unit.MdmInfo, "uId": f.unit.UID, "eventStatus": state, "eventType": operation, "numCompleted": completed, "numRequested": 1})
		return f.tx(func(tx pgx.Tx) error { return ApplyStatusTx(f.ctx, tx, f.uid, event, raw) })
	}
	f.prepare(t, Associate, "fixture-initial", []Assignment{a})
	if err := complete("fixture-initial", Associate, "COMPLETE", 1); err != nil {
		t.Fatal(err)
	}
	f.prepare(t, Disassociate, "fixture-uncertain-disassociate", []Assignment{a})
	if err := complete("fixture-uncertain-disassociate", Disassociate, "FAILED", 0); err != nil {
		t.Fatal(err)
	}
	l, err := f.licence(a)
	if err != nil || l.Assigned || !l.Uncertain || l.StateAt(time.Now()) != "unknown" {
		t.Fatalf("failed disassociation retained old licence authority: %+v %v", l, err)
	}
	f.prepare(t, Associate, "fixture-explicit-reconcile", []Assignment{a})
	if err := complete("fixture-explicit-reconcile", Associate, "COMPLETE", 1); err != nil {
		t.Fatal(err)
	}
	l, err = f.licence(a)
	if err != nil || !l.Assigned || l.Uncertain {
		t.Fatalf("explicit reconciliation did not restore proven licence: %+v %v", l, err)
	}
}

// The fixture device is a Mac: 26.0 is the macOS floor of the app.managed
// declaration, 25.0 is below it. The iPhone case, whose typed app.managed.list
// comes from its own subscription, is
// TestIPhoneOwnershipLatchesFromTheTypedManagedAppList.
func TestOwnershipRequiresCurrentAssignedStatusAndLatches(t *testing.T) {
	t.Parallel()
	f := newLedgerFixture(t)
	enrolment := uuid.New()
	generation := uuid.New()
	report := uuid.New()
	declarationID := uuid.New()
	revision := uuid.New()
	channel := "apps-owner-" + uuid.NewString()
	bundle := "app.example.fixture"
	declaration := "fixture.managed-app"
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'macos','Mac','macOS','26.0',$2,'fixture-serial-1')`, []any{channel, generation}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, []any{enrolment, channel}},
		{`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed',$2)`, []any{declarationID, declaration}},
		{`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"AppStoreID":"123456"}')`, []any{revision, declarationID}},
		{`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, []any{declarationID, revision}},
		{`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, []any{uuid.New(), declarationID, enrolment}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, query.sql, query.args...); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture')`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed"],"activations":["com.apple.activation.simple"]}}}' WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	f.capabilityReport(t, enrolment)
	a := Assignment{"123456", "STDQ", "fixture-serial-1"}
	plan := func() (DeliveryPlan, error) {
		var p DeliveryPlan
		err := f.tx(func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if err != nil {
				return err
			}
			p, err = PlanManagedAppTx(f.ctx, tx, scope, f.uid, enrolment, a, bundle)
			return err
		})
		return p, err
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{a})
	if _, err := plan(); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("accepted event authorized a plan: %v", err)
	}
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	p, err := plan()
	if err != nil || p.Route != AppDeclaration {
		t.Fatalf("persisted macOS 26.0 target not declarative: %q %v", p.Route, err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := plan(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("earlier-generation capability authorized native delivery: %v", err)
	}
	f.capabilityReport(t, enrolment)
	if current, err := plan(); err != nil || current.Route != AppDeclaration {
		t.Fatalf("renewed capability not admitted: %q %v", current.Route, err)
	}
	var payload map[string]any
	if json.Unmarshal(p.Payload, &payload) != nil || payload["AppStoreID"] != "123456" || payload["InstallBehavior"].(map[string]any)["License"].(map[string]any)["Assignment"] != "Device" {
		t.Fatal("wrong native payload")
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET os_version='25.0' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}

	if _, err := plan(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("pending native assignment permitted fallback: %v", err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declarationID, enrolment); err != nil {
		t.Fatal(err)
	}
	p, err = plan()
	if err != nil || p.Route != InstallApplication {
		t.Fatalf("persisted old target not imperative: %q %v", p.Route, err)
	}
	if json.Unmarshal(p.Payload, &payload) != nil || payload["iTunesStoreID"] != float64(123456) || payload["Options"].(map[string]any)["PurchaseMethod"] != float64(1) {
		t.Fatal("wrong imperative payload")
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET os_version='26.0' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declarationID, enrolment); err != nil {
		t.Fatal(err)
	}

	confirm := func() error {
		return f.tx(func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if err != nil {
				return err
			}
			return ConfirmOwnershipTx(f.ctx, tx, scope, enrolment, bundle, declaration)
		})
	}
	if err := confirm(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("desired state alone confirmed ownership: %v", err)
	}
	at := time.Now().UTC()
	items := []statusfacts.ItemValue{{Name: "app.managed.list", Value: json.RawMessage(`[{"identifier":"app.example.fixture","declaration-identifier":"fixture.managed-app","state":"managed"}]`)}}
	document, err := statusfacts.Apply(statusfacts.Unreported(), items, false, report, at, declarative.StatusItemsForTarget(schema.Target{OS: "macOS", Platform: "macos"}))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(document)
	reportJSON := []byte(`{"StatusItems":{"app.managed.list":[{"identifier":"app.example.fixture","declaration-identifier":"fixture.managed-app","state":"managed"}]},"Errors":[]}`)
	digest := sha256.Sum256(reportJSON)
	if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES($1,$2,$3,$4,$5)`, report, enrolment, reportJSON, digest[:], generation); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,authentication_generation,updated_at) VALUES($1,$2,$3,$4,$5,clock_timestamp())`, enrolment, statusfacts.CurrentSchemaVersion, raw, report, generation); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if err = confirm(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("old-generation report confirmed ownership: %v", err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, generation); err != nil {
		t.Fatal(err)
	}
	if err = confirm(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{}' WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := plan(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("confirmed ownership fell back on capability loss: %v", err)
	}

	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if err = f.tx(func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if err != nil {
			return err
		}
		owned, err := OwnershipTx(f.ctx, tx, scope, enrolment, bundle)
		if err != nil {
			return err
		}
		if !owned {
			t.Fatal("one-way ownership lost after reauthentication")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

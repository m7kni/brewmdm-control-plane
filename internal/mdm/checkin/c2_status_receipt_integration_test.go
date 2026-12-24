package checkin

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Exercises the real signed CheckIn -> owned lifecycle -> DDM engine -> report
// transaction. The existing graph supplies a local issued identity as a fixture
// precondition, not SCEP issuance or a positive family-history baseline. No C2
// observer is installed: persistence must not depend on a fake phase consumer.
func TestC2SignedStatusFirstWireAndHistoricalContent(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	engine := declarative.NewPostgresEngine(f.pool, false)
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "Authenticate", "UDID": f.channel,
		"ProductName": "iPhone16,2", "OSVersion": "18.0",
	}, 200)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "c2-receipt"), 200)
	var enrolment uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	// Authenticate/TokenUpdate do not establish supervision. Seed known false
	// through the existing application-role query so the real validation target
	// has an ordinary device enrollment axis. This is a synthetic precondition,
	// not DeviceInformation transport, supervised enrollment or family birth proof.
	queries := mdmdb.New(f.pool)
	if err := queries.RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{
		DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: false, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	target, err := queries.GetMDMDeclarationManifestTarget(f.ctx, pgtype.UUID{Bytes: enrolment, Valid: true})
	if err != nil || !target.Enrollment.Valid || target.Enrollment.String != "device" || !target.SupervisionKnown || target.Supervised {
		t.Fatalf("ordinary device enrollment-axis fixture unavailable: %v", err)
	}
	if err := engine.Enable(f.ctx, enrolment, "c2 signed receipt proof"); err != nil {
		t.Fatal(err)
	}

	empty := `{"activations":[],"configurations":[],"assets":[],"management":[]}`
	items := func(marker string) string {
		return `{"management.declarations":` + empty + `,"device.operating-system.build-version":"` + marker + `"}`
	}
	clean := func(marker string) string {
		return `{"StatusItems":` + items(marker) + `,"Errors":[],"FullReport":true}`
	}
	send := func(raw string, want int) {
		t.Helper()
		requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status", "Data": []byte(raw)}, want)
	}
	type witness struct {
		id          uuid.UUID
		raw         []byte
		disposition string
		wire        []byte
	}
	read := func(marker string) witness {
		t.Helper()
		var w witness
		var valid bool
		err := f.pool.QueryRow(f.ctx, `SELECT receipt.report_id,to_jsonb(receipt),receipt.disposition,receipt.wire_sha256,
 receipt.report_digest=report.report_digest AND receipt.first_received_at=report.received_at
 AND receipt.authentication_generation=report.authentication_generation
 AND receipt.authentication_generation=device.authentication_generation
 AND receipt.device_channel_id=enrolment.device_channel_id AND receipt.enrolment_id=report.enrolment_id
 FROM mdm_c2_status_first_receipts receipt JOIN mdm_declaration_status_reports report ON report.id=receipt.report_id
 JOIN mdm_enrolments enrolment ON enrolment.id=receipt.enrolment_id JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 WHERE report.enrolment_id=$1 AND report.report->'StatusItems'->>'device.operating-system.build-version'=$2`, enrolment, marker).Scan(&w.id, &w.raw, &w.disposition, &w.wire, &valid)
		if err != nil || !valid {
			t.Fatalf("receipt lost actual producer/target provenance: %v", err)
		}
		return w
	}

	// These have the same JSONB content as a later complete clean request. The
	// first ambiguous wire must own the immutable negative disposition forever.
	for index, mutate := range []func(string) string{
		func(marker string) string {
			return `{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"old"}]}},"StatusItems":` + items(marker) + `,"Errors":[],"FullReport":true}`
		},
		func(marker string) string {
			return `{"StatusItems":` + items(marker) + `,"Errors":[{"StatusItem":"management.declarations"}],"Errors":[],"FullReport":true}`
		},
		func(marker string) string {
			return `{"StatusItems":` + items(marker) + `,"Errors":[],"FullReport":false,"FullReport":true}`
		},
	} {
		marker := fmt.Sprintf("ambiguous-%d", index)
		raw := mutate(marker)
		send(raw, 200)
		before := read(marker)
		digest := sha256.Sum256([]byte(raw))
		if before.disposition == "complete" || !bytes.Equal(before.wire, digest[:]) {
			t.Fatal("ambiguous signed wire certified or digest replaced")
		}
		send(clean(marker), 200)
		after := read(marker)
		if before.id != after.id || !bytes.Equal(before.raw, after.raw) {
			t.Fatal("clean equivalent upgraded first-wire disposition")
		}
	}

	// Reachable positive control, followed by a real A/B/A ingestion. The global
	// applied cursor must advance back to A without minting another certificate.
	send(clean("A"), 200)
	a := read("A")
	if a.disposition != "complete" {
		t.Fatalf("new clean signed receipt=%s", a.disposition)
	}
	send(clean("B"), 200)
	send(clean("A"), 200)
	if after := read("A"); !bytes.Equal(a.raw, after.raw) {
		t.Fatal("A/B/A refreshed first receipt")
	}
	var reports, receipts int
	var applied, replay int64
	var lastApplied uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1),
 (SELECT count(*) FROM mdm_c2_status_first_receipts WHERE enrolment_id=$1),applied_tally,replay_tally,last_applied_report_id
 FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolment).Scan(&reports, &receipts, &applied, &replay, &lastApplied); err != nil || reports != 5 || receipts != 5 || applied != 6 || replay != 3 || lastApplied != a.id {
		t.Fatalf("global A/B/A contract changed: reports=%d receipts=%d applied=%d replay=%d lastA=%t err=%v", reports, receipts, applied, replay, lastApplied == a.id, err)
	}

	// A positive certificate cannot be rewritten by an ambiguous replay either.
	send(`{"StatusItems":`+items("A")+`,"Errors":[{"StatusItem":"management.declarations"}],"Errors":[],"FullReport":true}`, 200)
	if after := read("A"); !bytes.Equal(a.raw, after.raw) {
		t.Fatal("ambiguous replay rewrote positive first receipt")
	}

	// Database fault at the receipt write must roll back global report storage,
	// projections and the ingest cursor as one transaction, without a callback.
	before := statusStateSnapshot(t, f.h, enrolment, f.channel)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION fail_c2_receipt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'receipt fault'; END $$; CREATE TRIGGER fail_c2_receipt BEFORE INSERT ON mdm_c2_status_first_receipts FOR EACH ROW EXECUTE FUNCTION fail_c2_receipt()`); err != nil {
		t.Fatal(err)
	}
	send(clean("rollback"), 503)
	if after := statusStateSnapshot(t, f.h, enrolment, f.channel); !bytes.Equal(before, after) {
		t.Fatal("failed first receipt partly committed global ingestion")
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER fail_c2_receipt ON mdm_c2_status_first_receipts`); err != nil {
		t.Fatal(err)
	}
	send(clean("rollback"), 200)
	if read("rollback").disposition != "complete" {
		t.Fatal("rolled-back INSERT consumed first-receipt authority")
	}
	// The empty parent is a real path segment, not the StatusItems root.
	// Projection stores it as unknown; the signed first receipt must not certify
	// its nested declarations as a recognized management.declarations item.
	var unknownBefore, droppedBefore int64
	if err := f.pool.QueryRow(f.ctx, `SELECT unknown_tally,dropped_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolment).Scan(&unknownBefore, &droppedBefore); err != nil {
		t.Fatal(err)
	}
	emptyParent := `{"StatusItems":{"":{"management.declarations":` + empty + `},"device.operating-system.build-version":"empty-parent"},"Errors":[],"FullReport":true}`
	send(emptyParent, 200)
	negative := read("empty-parent")
	digest := sha256.Sum256([]byte(emptyParent))
	if negative.disposition != "ambiguous-declarations" || !bytes.Equal(negative.wire, digest[:]) {
		t.Fatalf("empty-parent signed first receipt=%s; raw-wire digest retained=%t", negative.disposition, bytes.Equal(negative.wire, digest[:]))
	}
	var unknownAfter, droppedAfter int64
	if err := f.pool.QueryRow(f.ctx, `SELECT unknown_tally,dropped_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolment).Scan(&unknownAfter, &droppedAfter); err != nil || unknownAfter <= unknownBefore || droppedAfter != droppedBefore {
		t.Fatalf("empty-parent projection must remain unknown, not dropped: unknown=%d->%d dropped=%d->%d err=%v", unknownBefore, unknownAfter, droppedBefore, droppedAfter, err)
	}
	send(emptyParent, 200)
	if after := read("empty-parent"); negative.id != after.id || !bytes.Equal(negative.raw, after.raw) {
		t.Fatal("empty-parent replay rewrote negative first receipt")
	}

	for _, statement := range []string{
		`UPDATE mdm_c2_status_first_receipts SET wire_sha256=decode(repeat('ab',32),'hex') WHERE report_id=$1`,
		`DELETE FROM mdm_c2_status_first_receipts WHERE report_id=$1`,
	} {
		_, err := f.pool.Exec(f.ctx, statement, a.id)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("immutable first receipt requires privilege denial, got %v", err)
		}
	}
}

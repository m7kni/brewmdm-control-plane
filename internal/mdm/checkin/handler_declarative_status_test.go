package checkin

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// unenrolWireStatus is the numeric HTTP 401, which removes the enrolment from the
// device. Only AuditedUnenrol may name http.StatusUnauthorized, so this package's
// own guard test keeps the status report tests off that identifier.
const unenrolWireStatus = 401

// Apple documents a 200 answer with an empty body for a status report and a 404
// for an absent declaration. It does not document what a device does with any
// other status for a status report. The handler therefore keeps one rule for
// every DeclarativeManagement error: 404 only for ErrDeclarationNotFound, 503
// for the rest, never 401 (which would remove the enrolment from the device).
func TestStatusEndpointErrorMappingIsOnly404Or503(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{"accepted", nil, http.StatusOK},
		{"content refusal", errors.New("declarative status report is missing Errors"), http.StatusServiceUnavailable},
		{"enrolment not enabled", fmt.Errorf("declarative management is not enabled: %w", pgx.ErrNoRows), http.StatusServiceUnavailable},
		{"bare no-rows", pgx.ErrNoRows, http.StatusServiceUnavailable},
		{"authentication sentinel", ErrUnauthenticated, http.StatusServiceUnavailable},
		{"wrapped declaration not found", fmt.Errorf("lookup: %w", declarative.ErrDeclarationNotFound), http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			message := &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: "ddm-device"}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "status", Data: []byte(`{"StatusItems":{},"Errors":[]}`)}
			body, err := plist.Marshal(message)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(body))
			response := httptest.NewRecorder()
			NewHandler(HandlerConfig{Verifier: acceptingVerifier{}, Service: &declarativeResponseService{err: test.err}}).ServeHTTP(response, request)
			if response.Code != test.want || response.Code == unenrolWireStatus || response.Body.Len() != 0 {
				t.Fatalf("status = %d with %d body bytes, want %d with none", response.Code, response.Body.Len(), test.want)
			}
		})
	}
}

// Signed device check-in, real declarative engine and PostgreSQL: which status
// reports are answered 200 and stored, and which are answered 503 and leave no
// trace. The reports are synthetic and derived from Apple's StatusReport schema.
func TestSignedStatusReportAcceptanceAndRefusal(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	engine := declarative.NewPostgresEngine(f.pool, false)
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "Authenticate", "UDID": f.channel,
		"ProductName": "iPhone16,2", "OSVersion": "18.0",
	}, 200)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "status-refusal"), 200)
	var enrolment uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	if err := mdmdb.New(f.pool).RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{
		DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: false, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	send := func(raw string, want int) {
		t.Helper()
		requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status", "Data": []byte(raw)}, want)
	}
	reports := func() int {
		t.Helper()
		var count int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1`, enrolment).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	item := func(marker string) string {
		return `"device.operating-system.build-version":"` + marker + `"`
	}

	// A valid report for an enrolment whose declarative management is not
	// enabled yet: the no-rows error is answered 503 and nothing is stored.
	notEnabled := statusStateSnapshot(t, f.h, enrolment, f.channel)
	send(`{"StatusItems":{`+item("not-enabled")+`},"Errors":[],"FullReport":true}`, 503)
	if !bytes.Equal(notEnabled, statusStateSnapshot(t, f.h, enrolment, f.channel)) || reports() != 0 {
		t.Fatal("a report for a not-enabled enrolment left state behind")
	}
	if err := engine.Enable(f.ctx, enrolment, "status refusal proof"); err != nil {
		t.Fatal(err)
	}

	accepted := []struct{ name, report string }{
		{"empty Errors with FullReport omitted", `{"StatusItems":{` + item("a") + `},"Errors":[]}`},
		{"full report", `{"StatusItems":{` + item("b") + `},"Errors":[],"FullReport":true}`},
		{"incremental report", `{"StatusItems":{` + item("c") + `},"Errors":[],"FullReport":false}`},
		{"nested item", `{"StatusItems":{"device":{"operating-system":{"build-version":"d"}}},"Errors":[]}`},
		{"error with reasons", `{"StatusItems":{` + item("e") + `},"Errors":[{"StatusItem":"device.model.identifier","Reasons":[{"Code":"Error.Unavailable","Description":"Unavailable","Details":{"key":"value"}}]}]}`},
		{"error without reasons", `{"StatusItems":{` + item("f") + `},"Errors":[{"StatusItem":"device.model.identifier"}]}`},
		{"unknown extra key", `{"StatusItems":{` + item("g") + `},"Errors":[],"FutureKey":"value"}`},
		{"unknown status item", `{"StatusItems":{"future.item":"value",` + item("h") + `},"Errors":[]}`},
		{"hundreds of KiB, inside the message bound", `{"StatusItems":{` + item(strings.Repeat("x", 300<<10)) + `},"Errors":[]}`},
	}
	for index, test := range accepted {
		before := reports()
		send(test.report, 200)
		if after := reports(); after != before+1 {
			t.Fatalf("%s: stored reports %d -> %d, want one more (case %d)", test.name, before, after, index)
		}
	}

	tooMany := make([]string, 0, 257)
	for index := 0; index <= 256; index++ {
		tooMany = append(tooMany, fmt.Sprintf(`"future.item-%d":1`, index))
	}
	refused := []struct{ name, report string }{
		{"not JSON", `not json`},
		{"Errors omitted", `{"StatusItems":{` + item("r1") + `}}`},
		{"StatusItems omitted", `{"Errors":[]}`},
		{"Errors not an array", `{"StatusItems":{},"Errors":{}}`},
		{"FullReport not a boolean", `{"StatusItems":{` + item("r2") + `},"Errors":[],"FullReport":"true"}`},
		{"error without StatusItem", `{"StatusItems":{},"Errors":[{"Reasons":[]}]}`},
		{"reason without Code", `{"StatusItems":{},"Errors":[{"StatusItem":"a","Reasons":[{"Description":"d"}]}]}`},
		{"schema-valid, over the item limit", `{"StatusItems":{` + strings.Join(tooMany, ",") + `},"Errors":[]}`},
		{"schema-valid, same item flat and nested", `{"StatusItems":{` + item("r3") + `,"device":{"operating-system":{"build-version":"r4"}}},"Errors":[]}`},
	}
	for _, test := range refused {
		before := statusStateSnapshot(t, f.h, enrolment, f.channel)
		send(test.report, 503)
		if !bytes.Equal(before, statusStateSnapshot(t, f.h, enrolment, f.channel)) {
			t.Fatalf("%s: a refused report changed stored state", test.name)
		}
	}

	// A refusal leaves nothing wedged: the next valid report is accepted.
	before := reports()
	send(`{"StatusItems":{`+item("after-refusals")+`},"Errors":[],"FullReport":true}`, 200)
	if reports() != before+1 {
		t.Fatal("a valid report after refusals was not stored")
	}

	// A signed device can send these items without a subscription. Verify that
	// the handler and store enforce the same masking as the status projector,
	// while an ordinary sibling from the same report still becomes a fact.
	const canary = "synthetic-status-credential-canary"
	for _, test := range []struct {
		name, build, report string
	}{
		{"flat", "22A111", `{"StatusItems":{"mdm.push-token":"` + canary + `","mdm.push-magic":"` + canary + `","enhanced-logging.applecare-token":"` + canary + `","device.operating-system.build-version":"22A111"},"Errors":[],"FullReport":true}`},
		{"nested", "22A112", `{"StatusItems":{"mdm":{"push-token":"` + canary + `","push-magic":"` + canary + `"},"enhanced-logging":{"applecare-token":"` + canary + `"},"device":{"operating-system":{"build-version":"22A112"}}},"Errors":[],"FullReport":true}`},
	} {
		send(test.report, 200)
		var stored []byte
		var currentBuild bool
		var credentials int
		err := f.pool.QueryRow(f.ctx, `SELECT report.report,
 EXISTS (SELECT 1 FROM mdm_declaration_status_facts
  WHERE enrolment_id=$1 AND report_id=report.id
    AND path='device.operating-system.build-version' AND value=to_jsonb($2::text)),
 (SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1
  AND status_item IN ('mdm.push-token','mdm.push-magic','enhanced-logging.applecare-token'))
 FROM mdm_declaration_status_ingest ingest
 JOIN mdm_declaration_status_reports report ON report.id=ingest.last_report_id
 WHERE ingest.enrolment_id=$1`, enrolment, test.build).Scan(&stored, &currentBuild, &credentials)
		if err != nil {
			t.Fatalf("%s status custody readback: %v", test.name, err)
		}
		if bytes.Count(stored, []byte(`"[masked]"`)) != 3 || !currentBuild || credentials != 0 {
			t.Errorf("%s signed status did not mask all credentials and retain the current build fact", test.name)
		}
		if bytes.Contains(statusStateSnapshot(t, f.h, enrolment, f.channel), []byte(canary)) {
			t.Errorf("%s signed status left a credential value in stored state", test.name)
		}
	}
}

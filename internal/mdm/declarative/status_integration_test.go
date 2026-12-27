package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

var (
	statusEngineSchemaOnce   sync.Once
	statusEngineSchemaSource appschema.Source
	statusEngineSchemaErr    error
)

func statusEngine(t *testing.T) (context.Context, *testdb.Harness, *PostgresEngine, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	statusEngineSchemaOnce.Do(func() {
		files := fstestMapSchema(t, "../../../db/schema").(fstest.MapFS)
		if fragment, ok := files["PLACEHOLDER_mdm_device_facts_v2.sql"]; ok {
			if _, exists := files["999_mdm_device_facts_v2.sql"]; exists {
				statusEngineSchemaErr = errors.New("duplicate virtual schema key")
				return
			}
			files["999_mdm_device_facts_v2.sql"] = fragment
			delete(files, "PLACEHOLDER_mdm_device_facts_v2.sql")
		}
		statusEngineSchemaSource, statusEngineSchemaErr = appschema.BuildSQLOnly(files)
	})
	if statusEngineSchemaErr != nil {
		t.Fatal(statusEngineSchemaErr)
	}
	harness := testdb.StartWithSchema(t, statusEngineSchemaSource)
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	if err := engine.Enable(ctx, enrolmentID, "status-test"); err != nil {
		t.Fatal(err)
	}
	return ctx, harness, engine, enrolmentID
}
func serveStatus(ctx context.Context, t *testing.T, engine *PostgresEngine, enrolmentID uuid.UUID, report string) error {
	t.Helper()
	_, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointStatus, []byte(report)))
	return err
}
func factValue(ctx context.Context, t *testing.T, harness *testdb.Harness, enrolmentID uuid.UUID, path string) string {
	t.Helper()
	var value string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT value::text FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path=$2`, enrolmentID, path).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func statusIngestionSideEffectCounts(ctx context.Context, t *testing.T, harness *testdb.Harness) (commands, queued, receipts, audits int) {
	t.Helper()
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
    (SELECT count(*) FROM mdm_commands),
    (SELECT count(*) FROM mdm_enrolment_queue),
    (SELECT count(*) FROM mdm_declaration_operator_receipts),
    (SELECT count(*) FROM audit_events)`).Scan(&commands, &queued, &receipts, &audits); err != nil {
		t.Fatal(err)
	}
	return commands, queued, receipts, audits
}

func TestEnhancedLoggingEligibilityStatusIngestUsesTheEnrolmentScope(t *testing.T) {
	t.Parallel()
	const path = "enhanced-logging.noninteractive-eligibility"
	cases := []struct {
		name, platform, family, channelType, userChannel string
		supervised, want                                 bool
	}{
		{"supervised iPhone system", "ios", "iPhone", "device", "", true, true},
		{"unsupervised iPhone system", "ios", "iPhone", "device", "", false, false},
		{"iPhone User Enrollment", "ios", "iPhone", "user-enrollment-device", "", false, false},
		{"supervised Mac system", "macos", "Mac", "device", "", true, false},
		{"supervised Mac user", "macos", "Mac", "user", "synthetic-user", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform=$1, model_family=$2, os_version='27.2' WHERE device_channel_id='declarative-engine'`, tc.platform, tc.family); err != nil {
				t.Fatal(err)
			}
			normalisedID := "declarative-engine"
			if tc.userChannel != "" {
				normalisedID += ":" + tc.userChannel
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES ($1,'declarative-engine')`, tc.userChannel); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type=$1, user_channel_id=NULLIF($2,''), supervised=$3, normalised_id=$4 WHERE id=$5`, tc.channelType, tc.userChannel, tc.supervised, normalisedID, id); err != nil {
				t.Fatal(err)
			}
			report := func(items string) {
				t.Helper()
				request := declarativeRequest(id, endpointStatus, []byte(`{"StatusItems":`+items+`,"Errors":[]}`))
				request.Channel.Type, request.Channel.UserChannelID, request.Channel.NormalisedID = tc.channelType, tc.userChannel, normalisedID
				if _, err := engine.Serve(ctx, request); err != nil {
					t.Fatal(err)
				}
			}
			requireAbsent := func() {
				t.Helper()
				var present bool
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path=$2)`, id, path).Scan(&present); err != nil || present {
					t.Fatalf("eligibility fact present=%t, read error=%v", present, err)
				}
			}
			report(`{"enhanced-logging.noninteractive-eligibility":false}`)
			if !tc.want {
				requireAbsent()
				return
			}
			if got := factValue(ctx, t, h, id, path); got != "false" {
				t.Fatal("reported false was not preserved")
			}
			report(`{"enhanced-logging":{"noninteractive-eligibility":{"member":"synthetic-marker"}}}`)
			requireAbsent()
		})
	}
}

func TestSoftwareUpdateFactsReplaceDictionariesAndInvalidateErrors(t *testing.T) {
	t.Parallel()
	ctx, h, _, id := statusEngine(t)
	engine := NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	// Constructed from the five pinned Apple status schemas, not device data.
	values := `"softwareupdate.device-id":"","softwareupdate.install-state":"prepared","softwareupdate.install-reason":{"reason":["declaration","declaration"],"declaration-id":"D","extension":"raw-only"},"softwareupdate.pending-version":{"os-version":"26.1","build-version":"25B","target-local-date-time":"2028-02-29T18:30:00"},"softwareupdate.failure-reason":{"count":1,"reason":"Constructed failure","timestamp":"2026-10-01T12:00:00.123+01:00"}`
	report := func(raw string) {
		t.Helper()
		if err := serveStatus(ctx, t, engine, id, raw); err != nil {
			t.Fatal(err)
		}
	}
	read := func() statusfacts.DeviceFacts {
		t.Helper()
		var raw []byte
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		doc, err := statusfacts.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		if doc.SchemaVersion != statusfacts.CurrentSchemaVersion {
			t.Fatal("accepted status did not produce v2")
		}
		return doc
	}
	find := func(doc statusfacts.DeviceFacts, name string) statusfacts.Item {
		t.Helper()
		for _, item := range doc.Items {
			if item.StatusItem == name {
				return item
			}
		}
		t.Fatalf("missing typed item %s", name)
		return statusfacts.Item{}
	}
	report(`{"StatusItems":{` + values + `},"Errors":[],"FullReport":true}`)
	first := read()
	for _, name := range []string{"device-id", "install-state", "install-reason", "pending-version", "failure-reason"} {
		item := find(first, "softwareupdate."+name)
		if item.State != "reported" || item.ReportID == nil || item.ObservedAt == nil {
			t.Fatalf("reported item absent: %+v", item)
		}
	}
	var installReason struct {
		Reason []string `json:"reason"`
	}
	if json.Unmarshal(find(first, "softwareupdate.install-reason").Value, &installReason) != nil || len(installReason.Reason) != 2 || installReason.Reason[0] != "declaration" || installReason.Reason[1] != "declaration" {
		t.Fatal("source reason order/duplicates changed")
	}
	if bytes.Contains(find(first, "softwareupdate.install-reason").Value, []byte("extension")) {
		t.Fatal("raw extension escaped typed dictionary")
	}
	var rawReason []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT value FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='softwareupdate.install-reason'`, id).Scan(&rawReason); err != nil || !bytes.Contains(rawReason, []byte("raw-only")) {
		t.Fatalf("accepted raw extension lost: %v", err)
	}
	report(`{"StatusItems":{"softwareupdate.install-reason":{"reason":[]},"softwareupdate.pending-version":{"os-version":"","build-version":""},"softwareupdate.failure-reason":{"count":0}},"Errors":[]}`)
	replaced := read()
	for name, key := range map[string]string{"install-reason": "declaration-id", "pending-version": "target-local-date-time", "failure-reason": "timestamp"} {
		if bytes.Contains(find(replaced, "softwareupdate."+name).Value, []byte(key)) {
			t.Fatal("dictionary replacement retained optional field")
		}
	}
	// Recognized malformed values invalidate the whole dictionary, rather than
	// retaining earlier values or patching required fields.
	for _, raw := range []string{`{"softwareupdate.install-reason":{"reason":null},"softwareupdate.pending-version":{"os-version":"26.1"},"softwareupdate.failure-reason":{"count":9007199254740992}}`, `{"softwareupdate.install-reason":{"reason":[],"declaration-id":"D"},"softwareupdate.pending-version":{"os-version":"26.1","build-version":"25B","target-local-date-time":"2027-02-29T18:30:00"},"softwareupdate.failure-reason":{"count":0,"reason":"contradiction"}}`} {
		report(`{"StatusItems":` + raw + `,"Errors":[]}`)
		doc := read()
		for _, name := range []string{"install-reason", "pending-version", "failure-reason"} {
			item := find(doc, "softwareupdate."+name)
			if item.State != "invalid" || string(item.Value) != "null" || item.ReportID == nil || item.ObservedAt == nil {
				t.Fatalf("malformed dictionary retained usability: %+v", item)
			}
		}
	}
	// A neighboring unknown error cannot invalidate a prefix-matching item.
	report(`{"StatusItems":{` + values + `},"Errors":[{"StatusItem":"softwareupdate.install-state.extra","Reasons":[{"Code":"unavailable"}]}]}`)
	if find(read(), "softwareupdate.install-state").State != "reported" {
		t.Fatal("unknown error invalidated neighboring item")
	}
	errorsRaw := `[{"StatusItem":"softwareupdate.device-id"},{"StatusItem":"softwareupdate.install-state"},{"StatusItem":"softwareupdate.install-state"},{"StatusItem":"softwareupdate.install-reason"},{"StatusItem":"softwareupdate.pending-version"},{"StatusItem":"softwareupdate.failure-reason"}]`
	for _, full := range []bool{false, true} {
		fullValue := "false"
		if full {
			fullValue = "true"
		}
		report(`{"StatusItems":{` + values + `},"Errors":` + errorsRaw + `,"FullReport":` + fullValue + `}`)
		invalid := read()
		var applied uuid.UUID
		var at time.Time
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_applied_report_id,last_report_at FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&applied, &at); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"device-id", "install-state", "install-reason", "pending-version", "failure-reason"} {
			item := find(invalid, "softwareupdate."+name)
			if item.State != "invalid" || string(item.Value) != "null" || item.ReportID == nil || *item.ReportID != applied.String() || item.ObservedAt == nil || !item.ObservedAt.Equal(at) {
				t.Fatalf("exact error did not override value with current provenance: %+v", item)
			}
		}
		report(`{"StatusItems":{"device.operating-system.version":"26.2"},"Errors":[]}`)
		unchanged := read()
		for _, name := range []string{"device-id", "install-state", "install-reason", "pending-version", "failure-reason"} {
			old, next := find(invalid, "softwareupdate."+name), find(unchanged, "softwareupdate."+name)
			if next.State != "invalid" || string(next.Value) != "null" || *old.ReportID != *next.ReportID || !old.ObservedAt.Equal(*next.ObservedAt) {
				t.Fatal("unrelated incremental report resurrected/freshened invalid evidence")
			}
		}
	}
}

func TestSoftwareUpdateFactsOmissionAndReplayProvenance(t *testing.T) {
	t.Parallel()
	ctx, h, _, id := statusEngine(t)
	engine := NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	a := `{"StatusItems":{"device.operating-system.version":"26.0","softwareupdate.install-state":"prepared","softwareupdate.install-reason":{"reason":["declaration"],"declaration-id":"A"}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, a); err != nil {
		t.Fatal(err)
	}
	read := func() ([]byte, time.Time, int) {
		t.Helper()
		var raw []byte
		var at time.Time
		var version int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts,updated_at,projection_version FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id).Scan(&raw, &at, &version); err != nil {
			t.Fatal(err)
		}
		return raw, at, version
	}
	first, firstAt, version := read()
	if version != statusfacts.CurrentSchemaVersion {
		t.Fatal("current persisted version missing")
	}
	if err := serveStatus(ctx, t, engine, id, a); err != nil {
		t.Fatal(err)
	}
	replay, replayAt, _ := read()
	if !bytes.Equal(first, replay) || !firstAt.Equal(replayAt) {
		t.Fatal("immediate replay freshened projection")
	}
	b := `{"StatusItems":{"softwareupdate.install-reason":{"reason":[]}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, b); err != nil {
		t.Fatal(err)
	}
	second, secondAt, _ := read()
	var d struct {
		Items []struct {
			Name  string          `json:"statusItem"`
			Value json.RawMessage `json:"value"`
			At    time.Time       `json:"observedAt"`
		} `json:"items"`
	}
	if json.Unmarshal(second, &d) != nil {
		t.Fatal("bad stored document")
	}
	for _, item := range d.Items {
		if item.Name == "softwareupdate.install-reason" && (bytes.Contains(item.Value, []byte("declaration-id")) || string(item.Value) != `{"reason": []}` && string(item.Value) != `{"reason":[]}`) {
			t.Fatal("dictionary omission patched old identifier")
		}
		if item.Name == "softwareupdate.install-state" && !item.At.Equal(firstAt) {
			t.Fatal("incremental omission changed provenance")
		}
	}
	if err := serveStatus(ctx, t, engine, id, a); err != nil {
		t.Fatal(err)
	}
	historical, historicalAt, _ := read()
	if !historicalAt.After(secondAt) || bytes.Equal(first, historical) {
		t.Fatal("A-B-A was mistaken for immediate replay")
	}
	// Construct genuine base-format v1 evidence in this disposable fixture, with
	// the existing cursor still pointing at A. Do not downgrade a stored v2 row.
	var legacy map[string]json.RawMessage
	if json.Unmarshal(historical, &legacy) != nil {
		t.Fatal("decode legacy construction")
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(legacy["items"], &items) != nil {
		t.Fatal("decode items")
	}
	retained := []map[string]json.RawMessage{}
	v1Definitions, err := statusfacts.DefinitionsForVersion(1)
	if err != nil {
		t.Fatal(err)
	}
	v1Names := map[string]bool{}
	for _, definition := range v1Definitions {
		v1Names[definition.Name] = true
	}
	for _, item := range items {
		var name string
		_ = json.Unmarshal(item["statusItem"], &name)
		if v1Names[name] {
			retained = append(retained, item)
		}
	}
	legacy["schemaVersion"] = json.RawMessage(`1`)
	legacy["items"], _ = json.Marshal(retained)
	v1, _ := json.Marshal(legacy)
	var report uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_applied_report_id FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&report); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation) SELECT $1,1,$2,$3,$4,authentication_generation FROM mdm_declaration_status_reports WHERE id=$3`, id, v1, report, historicalAt); err != nil {
		t.Fatal(err)
	}
	before, at, _ := read()
	if err := serveStatus(ctx, t, engine, id, a); err != nil {
		t.Fatal(err)
	}
	after, newAt, version := read()
	if version != 1 || !bytes.Equal(before, after) || !at.Equal(newAt) {
		t.Fatal("v1 immediate replay upgraded/freshened stored document")
	}
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"management.declarations":{}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	_, _, version = read()
	if version != statusfacts.CurrentSchemaVersion {
		t.Fatal("new report did not upgrade persisted v1")
	}
	full := `{"StatusItems":{},"Errors":[],"FullReport":true}`
	if err := serveStatus(ctx, t, engine, id, full); err != nil {
		t.Fatal(err)
	}
	raw, _, _ := read()
	var fullDoc struct {
		Items []struct {
			Name   string          `json:"statusItem"`
			State  string          `json:"state"`
			Value  json.RawMessage `json:"value"`
			At     *time.Time      `json:"observedAt"`
			Report *string         `json:"reportId"`
		} `json:"items"`
	}
	_ = json.Unmarshal(raw, &fullDoc)
	for _, item := range fullDoc.Items {
		if strings.HasPrefix(item.Name, "softwareupdate.") && (item.State != "unreported" || item.At != nil || item.Report != nil || string(item.Value) != "null") {
			t.Fatal("full omission preserved evidence")
		}
	}
}

func TestTypedStatusFactsPreserveObservationSemantics(t *testing.T) {
	t.Parallel()
	ctx, h, _, id := statusEngine(t)
	engine := NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	full := `{"StatusItems":{"device.operating-system.version":"26.0","diskmanagement.filevault.enabled":true,"package.list":[{"identifier":"A","version":"1","state":"installed"},{"identifier":"B","version":"1"}],"account.list.caldav":[]},"Errors":[],"FullReport":true}`
	if err := serveStatus(ctx, t, engine, id, full); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id).Scan(&raw); err != nil {
		t.Fatalf("typed accepted-report projection absent: %v", err)
	}
	var first struct {
		SchemaVersion int `json:"schemaVersion"`
		Items         []struct {
			StatusItem string          `json:"statusItem"`
			State      string          `json:"state"`
			Value      json.RawMessage `json:"value"`
			ReportID   string          `json:"reportId"`
			ObservedAt time.Time       `json:"observedAt"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &first); err != nil || first.SchemaVersion != statusfacts.CurrentSchemaVersion {
		t.Fatalf("typed document=%s err=%v", raw, err)
	}
	find := func(name string) (json.RawMessage, string, time.Time) {
		for _, item := range first.Items {
			if item.StatusItem == name {
				return item.Value, item.ReportID, item.ObservedAt
			}
		}
		t.Fatalf("typed registry omitted %s", name)
		return nil, "", time.Time{}
	}
	_, osReport, osTime := find("device.operating-system.version")
	patch := `{"StatusItems":{"package.list":[{"identifier":"A","version":"2"},{"identifier":"B","_removed":true}],"diskmanagement.filevault.enabled":"true"},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, patch); err != nil {
		t.Fatal(err)
	}
	var beforeReplay []byte
	var updated time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts,updated_at FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id).Scan(&beforeReplay, &updated); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, id, patch); err != nil {
		t.Fatal(err)
	}
	var afterReplay []byte
	var replayTime time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts,updated_at FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id).Scan(&afterReplay, &replayTime); err != nil || !bytes.Equal(beforeReplay, afterReplay) || !updated.Equal(replayTime) {
		t.Fatalf("replay changed typed provenance: %v", err)
	}
	if err := json.Unmarshal(afterReplay, &first); err != nil {
		t.Fatal(err)
	}
	_, report, observed := find("device.operating-system.version")
	if report != osReport || !observed.Equal(osTime) {
		t.Fatal("incremental omission freshened OS fact")
	}
	for _, item := range first.Items {
		if item.StatusItem == "diskmanagement.filevault.enabled" && (item.State != "invalid" || string(item.Value) != "null") {
			t.Fatal("malformed boolean retained current value")
		}
		if item.StatusItem == "package.list" {
			var entries []struct{ Identifier, Version string }
			if json.Unmarshal(item.Value, &entries) != nil || len(entries) != 1 || entries[0].Identifier != "A" || entries[0].Version != "2" {
				t.Fatalf("typed list patch=%s", item.Value)
			}
		}
	}
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"package.list":[]},"Errors":[],"FullReport":true}`); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &first); err != nil {
		t.Fatal(err)
	}
	for _, item := range first.Items {
		if item.StatusItem == "package.list" && (item.State != "reported" || string(item.Value) != "[]") {
			t.Fatal("empty full list not complete")
		}
		if item.StatusItem == "device.operating-system.version" && item.State != "unreported" {
			t.Fatal("full-report omission retained OS")
		}
	}
	beforeFailure := append([]byte(nil), raw...)
	failing := NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true).WithProfileStatusObserver(func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, StatusProjection) error {
		return errors.New("injected status observer refusal")
	})
	if err := serveStatus(ctx, t, failing, id, `{"StatusItems":{"device.operating-system.version":"28.0"},"Errors":[{"StatusItem":"package.list","Reasons":[{"Code":"unavailable"}]}]}`); err == nil {
		t.Fatal("failed observer accepted status transaction")
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id).Scan(&raw); err != nil || !bytes.Equal(beforeFailure, raw) {
		t.Fatalf("failed observer changed typed projection: %v", err)
	}
	var rawFacts, failedReports int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='device.operating-system.version'),(SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND report->'StatusItems'->>'device.operating-system.version'='28.0')`, id).Scan(&rawFacts, &failedReports); err != nil || rawFacts != 0 || failedReports != 0 {
		t.Fatalf("typed/raw rollback diverged: raw=%d reports=%d err=%v", rawFacts, failedReports, err)
	}
}

func TestDDMModelTargetUsesAppliedStateAndInvalidatesRemovedIdentity(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	read := func(wantPlatform, wantFamily, wantVersion string) {
		t.Helper()
		var p, f, v string
		err := h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(device.platform,''),COALESCE(device.model_family,''),COALESCE(device.os_version,'') FROM mdm_devices device JOIN mdm_enrolments enrolment USING(device_channel_id) WHERE enrolment.id=$1`, id).Scan(&p, &f, &v)
		if err != nil || p != wantPlatform || f != wantFamily || v != wantVersion {
			t.Fatalf("model target=%q %q %q error=%v", p, f, v, err)
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
		if err != nil || target.Platform != wantPlatform || target.ModelFamily != wantFamily || target.OSVersion != wantVersion || (wantPlatform == "ios" && target.OS != "iOS") || (wantPlatform == "" && target.OS != "") {
			t.Fatalf("canonical DDM target=%+v error=%v", target, err)
		}
	}
	// Establish independent physical facts through the real acknowledged command
	// path and the existing source-constructed fixture, not a direct target UPDATE.
	establishDeviceInformation := func() {
		t.Helper()
		queue := command.NewPostgresQueue(h.ApplicationPool())
		commandID := uuid.NewString()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: []byte("queued-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if reply, err := queue.ReportAndNext(ctx, id, command.Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != commandID {
			t.Fatalf("send DeviceInformation=%+v err=%v", reply, err)
		}
		raw, err := os.ReadFile("../command/testdata/ios-device-information.plist")
		if err != nil {
			t.Fatal(err)
		}
		raw = bytes.ReplaceAll(raw, []byte("CONSTRUCTED-COMMAND-UUID"), []byte(commandID))
		raw = bytes.ReplaceAll(raw, []byte("native-iphone"), []byte("declarative-engine"))
		if _, err := queue.ReportAndNext(ctx, id, command.Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
			t.Fatal(err)
		}
		read("ios", "iPhone", "18.0")
	}
	establishDeviceInformation()
	// No DDM identity exists yet. Version-only and split initial identity reports
	// must not erase independently known, noncontradictory DeviceInformation.
	for _, report := range []string{
		`{"StatusItems":{"device.operating-system.version":"18.1"},"Errors":[]}`,
		`{"StatusItems":{"device.model.family":"iPhone"},"Errors":[]}`,
		`{"StatusItems":{"device.model.identifier":"iPhone16,2"},"Errors":[]}`,
		`{"StatusItems":{"device.operating-system.family":"iOS"},"Errors":[]}`,
	} {
		if err := serveStatus(ctx, t, engine, id, report); err != nil {
			t.Fatal(err)
		}
		read("ios", "iPhone", "18.1")
		var model, rawOS string
		var supervised, shared, ade bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT device.model_identifier,device.operating_system,enrolment.supervised,device.shared_ipad,enrolment.ade FROM mdm_devices device JOIN mdm_enrolments enrolment USING(device_channel_id) WHERE enrolment.id=$1`, id).Scan(&model, &rawOS, &supervised, &shared, &ade); err != nil || model != "iPhone16,2" || rawOS != "iOS" || !supervised || shared || ade {
			t.Fatalf("independent facts changed: model=%q rawOS=%q supervised=%v shared=%v ade=%v err=%v", model, rawOS, supervised, shared, ade, err)
		}
	}
	first := `{"StatusItems":{"device.model.family":"iPhone","device.model.identifier":"iPhone16,2","device.operating-system.family":"iOS","device.operating-system.version":"18.0"},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, first); err != nil {
		t.Fatal(err)
	}
	read("ios", "iPhone", "18.0")
	incremental := `{"StatusItems":{"device.operating-system.version":"18.1"},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, incremental); err != nil {
		t.Fatal(err)
	}
	read("ios", "iPhone", "18.1")
	if err := serveStatus(ctx, t, engine, id, incremental); err != nil {
		t.Fatal(err)
	}
	read("ios", "iPhone", "18.1")
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":null},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	read("", "", "")
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"iPad"},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	read("", "", "")
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"iPhone"},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	read("ios", "iPhone", "")
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{},"Errors":[],"FullReport":true}`); err != nil {
		t.Fatal(err)
	}
	read("", "", "")
	for _, tc := range []struct {
		name, report, platform, family string
	}{
		{"identifier-first", `{"StatusItems":{"device.model.identifier":"iPhone16,2"},"Errors":[]}`, "ios", "iPhone"},
		{"explicit-removal-before-first-identity", `{"StatusItems":{"device.model.family":null},"Errors":[]}`, "", ""},
		{"malformed-first-identity", `{"StatusItems":{"device.model.family":42},"Errors":[]}`, "", ""},
		{"conflicting-first-identity", `{"StatusItems":{"device.model.family":"iPad"},"Errors":[]}`, "", ""},
		{"incompatible-version", `{"StatusItems":{"device.operating-system.family":"macOS","device.operating-system.version":"18.2"},"Errors":[]}`, "", ""},
	} {
		t.Log(tc.name)
		if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{},"Errors":[],"FullReport":true}`); err != nil {
			t.Fatal(err)
		}
		establishDeviceInformation()
		if err := serveStatus(ctx, t, engine, id, tc.report); err != nil {
			t.Fatal(err)
		}
		wantVersion := ""
		if tc.platform != "" {
			wantVersion = "18.0"
		}
		read(tc.platform, tc.family, wantVersion)
	}
}

// A constructed DeviceInformation reply exercises the authenticated in-flight
// command boundary. It is not a recorded-device fixture.
func establishStatusDeviceInformation(ctx context.Context, t *testing.T, h *testdb.Harness, id uuid.UUID, identifier, version string) {
	t.Helper()
	establishStatusDeviceInformationWithIdentity(ctx, t, h, id, "UDID", identifier, version)
}

func establishStatusDeviceInformationWithIdentity(ctx context.Context, t *testing.T, h *testdb.Harness, id uuid.UUID, identityKey, identifier, version string) {
	t.Helper()
	queue := command.NewPostgresQueue(h.ApplicationPool())
	commandID := uuid.NewString()
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: []byte("queued-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if reply, err := queue.ReportAndNext(ctx, id, command.Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != commandID {
		t.Fatalf("send DeviceInformation=%+v err=%v", reply, err)
	}
	raw, err := os.ReadFile("../command/testdata/ios-device-information.plist")
	if err != nil {
		t.Fatal(err)
	}
	for old, next := range map[string]string{"CONSTRUCTED-COMMAND-UUID": commandID, "native-iphone": "declarative-engine", "iPhone16,2": identifier, "18.0": version, "<key>UDID</key>": "<key>" + identityKey + "</key>"} {
		raw = bytes.ReplaceAll(raw, []byte(old), []byte(next))
	}
	if _, err := queue.ReportAndNext(ctx, id, command.Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

func TestDDMPhysicalTargetTransitions(t *testing.T) {
	t.Parallel()
	read := func(ctx context.Context, t *testing.T, h *testdb.Harness, id uuid.UUID, wantPlatform, wantFamily, wantIdentifier, wantVersion string) {
		t.Helper()
		var p, f, identifier, version string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(device.platform,''),COALESCE(device.model_family,''),COALESCE(device.model_identifier,''),COALESCE(device.os_version,'') FROM mdm_devices device JOIN mdm_enrolments enrolment USING(device_channel_id) WHERE enrolment.id=$1`, id).Scan(&p, &f, &identifier, &version); err != nil || p != wantPlatform || f != wantFamily || identifier != wantIdentifier || version != wantVersion {
			t.Fatalf("physical target=%q/%q/%q/%q want=%q/%q/%q/%q err=%v", p, f, identifier, version, wantPlatform, wantFamily, wantIdentifier, wantVersion, err)
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
		if err != nil || target.Platform != wantPlatform || target.ModelFamily != wantFamily || target.OSVersion != wantVersion {
			t.Fatalf("canonical target=%+v err=%v", target, err)
		}
	}
	// Constructed public-boundary vectors, not device recordings. Physical
	// identity errors must work independently of the shipped typed registry and
	// with its subscription/typed-ingest flag off.
	for _, tc := range []struct {
		path, value                   string
		errorOnlyFirst, withdrawFirst bool
	}{
		{"device.model.family", "Mac", false, true},
		{"device.model.identifier", "VirtualMac2,1", true, false},
		{"device.operating-system.family", "macOS", false, false},
	} {
		t.Run("identity-error-"+tc.path, func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			engine = engine.WithStatusSubscriptionsEnabled(false)
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0","management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			baseline := SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.identity-error-baseline", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{id}}
			if _, err := engine.Save(ctx, baseline); err != nil {
				t.Fatalf("eligible baseline Save: %v", err)
			}
			second := baseline
			second.Identifier = "com.example.identity-error-assignment"
			declaration, err := engine.Save(ctx, second)
			if err != nil {
				t.Fatal(err)
			}
			if err := engine.Unassign(ctx, declaration, id); err != nil {
				t.Fatal(err)
			}
			refused := func(report string, identityKnown bool) {
				t.Helper()
				before := operatorEffects(t, operatorFixture{harness: h})
				if err := serveStatus(ctx, t, engine, id, report); err != nil {
					t.Fatal(err)
				}
				target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
				if err != nil {
					t.Fatal(err)
				}
				assignErr := engine.Assign(ctx, declaration, id)
				request := baseline
				request.Identifier = "com.example.identity-error-refused"
				_, saveErr := engine.Save(ctx, request)
				if assignErr == nil || saveErr == nil {
					t.Errorf("errored/incomplete identity authorized business effects: target=%+v Assign=%v Save=%v report=%s", target, assignErr, saveErr, report)
				}
				requireOperatorEffectsUnchanged(t, operatorFixture{harness: h}, before)
				p, family := "", ""
				if identityKnown {
					p, family = "macos", "Mac"
				}
				read(ctx, t, h, id, p, family, "VirtualMac2,1", "")
				var rawOS string
				var supervised, shared, ade bool
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT device.operating_system,enrolment.supervised,device.shared_ipad,enrolment.ade FROM mdm_devices device JOIN mdm_enrolments enrolment USING(device_channel_id) WHERE enrolment.id=$1`, id).Scan(&rawOS, &supervised, &shared, &ade); err != nil || rawOS != "macOS" || !supervised || shared || ade {
					t.Fatalf("identity error changed independent facts/provenance: %q %v %v %v err=%v", rawOS, supervised, shared, ade, err)
				}
			}
			if tc.withdrawFirst {
				refused(fmt.Sprintf(`{"StatusItems":{%q:null},"Errors":[]}`, tc.path), false)
			}
			for _, errorOnly := range []bool{tc.errorOnlyFirst, !tc.errorOnlyFirst} {
				items := map[string]any{}
				if !errorOnly {
					items[tc.path], items["device.operating-system.version"] = tc.value, "26.1"
				}
				raw, err := json.Marshal(map[string]any{"StatusItems": items, "Errors": []any{map[string]any{"StatusItem": tc.path, "Reasons": []any{map[string]any{"Code": "unavailable"}}}}})
				if err != nil {
					t.Fatal(err)
				}
				refused(string(raw), false)
				// Error witnesses affect physical eligibility, not accepted raw facts.
				if got := factValue(ctx, t, h, id, tc.path); got != fmt.Sprintf("%q", tc.value) {
					t.Fatalf("identity error rewrote raw fact: %s", got)
				}
				var beforeReplay, afterReplay time.Time
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT updated_at FROM mdm_devices WHERE device_channel_id='declarative-engine'`).Scan(&beforeReplay); err != nil {
					t.Fatal(err)
				}
				refused(string(raw), false)
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT updated_at FROM mdm_devices WHERE device_channel_id='declarative-engine'`).Scan(&afterReplay); err != nil || !beforeReplay.Equal(afterReplay) {
					t.Fatalf("immediate error replay reprojected physical target: %v", err)
				}
				// Unrelated reports and then a fresh version cannot launder the
				// retained raw identity through a lost error disposition.
				refused(`{"StatusItems":{"package.list":[]},"Errors":[]}`, false)
				refused(`{"StatusItems":{"device.operating-system.version":"26.8"},"Errors":[]}`, false)
				// Compatible identity-only recovery is still version-incomplete.
				refused(fmt.Sprintf(`{"StatusItems":{%q:%q},"Errors":[]}`, tc.path, tc.value), true)
				if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"26.2"},"Errors":[]}`); err != nil {
					t.Fatal(err)
				}
				read(ctx, t, h, id, "macos", "Mac", "VirtualMac2,1", "26.2")
				if err := engine.Assign(ctx, declaration, id); err != nil {
					t.Fatalf("valid fresh recovery did not restore Assign: %v", err)
				}
				if err := engine.Unassign(ctx, declaration, id); err != nil {
					t.Fatal(err)
				}
			}
			var typedRows int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, id).Scan(&typedRows); err != nil || typedRows != 0 {
				t.Fatalf("flag-off physical error handling authored typed facts: rows=%d err=%v", typedRows, err)
			}
		})
	}
	for _, identifier := range []any{nil, ""} {
		t.Run(fmt.Sprintf("absent-identifier-%v", identifier), func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET model_identifier=$1 WHERE device_channel_id='declarative-engine'`, identifier); err != nil {
				t.Fatal(err)
			}
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.identifier":"VirtualMac2,1"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "macos", "Mac", "VirtualMac2,1", "26.0")
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.identifier":"MacBookPro18,3"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "", "", "VirtualMac2,1", "")
		})
	}
	t.Run("version-only-full-withdrawal", func(t *testing.T) {
		ctx, h, engine, id := statusEngine(t)
		establishStatusDeviceInformation(ctx, t, h, id, "iPhone16,2", "18.0")
		if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"18.1"},"Errors":[]}`); err != nil {
			t.Fatal(err)
		}
		read(ctx, t, h, id, "ios", "iPhone", "iPhone16,2", "18.1")
		if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{},"Errors":[],"FullReport":true}`); err != nil {
			t.Fatal(err)
		}
		read(ctx, t, h, id, "ios", "iPhone", "iPhone16,2", "")
		var rawOS string
		var supervised, shared, ade bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT device.operating_system,enrolment.supervised,device.shared_ipad,enrolment.ade FROM mdm_devices device JOIN mdm_enrolments enrolment USING(device_channel_id) WHERE enrolment.id=$1`, id).Scan(&rawOS, &supervised, &shared, &ade); err != nil || rawOS != "iOS" || !supervised || shared || ade {
			t.Fatalf("withdrawal changed independent facts: %q %v %v %v err=%v", rawOS, supervised, shared, ade, err)
		}
	})
	for _, report := range []string{
		`{"StatusItems":{"device.operating-system.version":null},"Errors":[]}`,
		`{"StatusItems":{"device.operating-system.version":"not-a-version"},"Errors":[]}`,
		`{"StatusItems":{"device.operating-system.version":"18.9"},"Errors":[{"StatusItem":"device.operating-system.version","Reasons":[{"Code":"unavailable"}]}]}`,
	} {
		t.Run("unusable-version-"+report, func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			establishStatusDeviceInformation(ctx, t, h, id, "iPhone16,2", "18.0")
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"iPhone","device.model.identifier":"iPhone16,2","device.operating-system.family":"iOS","device.operating-system.version":"18.1"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			if err := serveStatus(ctx, t, engine, id, report); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "ios", "iPhone", "iPhone16,2", "")
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"iPhone"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "ios", "iPhone", "iPhone16,2", "")
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"18.2"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "ios", "iPhone", "iPhone16,2", "18.2")
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":null},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "", "", "iPhone16,2", "")
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"iPhone"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "ios", "iPhone", "iPhone16,2", "")
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"18.3"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "ios", "iPhone", "iPhone16,2", "18.3")
		})
	}
	for _, report := range []string{
		`{"StatusItems":{"device.model.identifier":"iPhone17,1"},"Errors":[]}`,
		`{"StatusItems":{"device.model.family":"iPhone","device.model.identifier":"iPhone17,1","device.operating-system.family":"iOS","device.operating-system.version":"18.2"},"Errors":[]}`,
	} {
		t.Run("conflicting-identity-"+report, func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			establishStatusDeviceInformation(ctx, t, h, id, "iPhone16,2", "18.0")
			if err := serveStatus(ctx, t, engine, id, report); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "", "", "iPhone16,2", "")
			// Reapplication after an intervening report must not gain delayed
			// replacement authority merely because classification is now unknown.
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"package.list":[]},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			if err := serveStatus(ctx, t, engine, id, report); err != nil {
				t.Fatal(err)
			}
			read(ctx, t, h, id, "", "", "iPhone16,2", "")
		})
	}
	t.Run("version-reported-while-unknown-is-not-recovery-evidence", func(t *testing.T) {
		ctx, h, engine, id := statusEngine(t)
		if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0"},"Errors":[]}`); err != nil {
			t.Fatal(err)
		}
		if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":null},"Errors":[]}`); err != nil {
			t.Fatal(err)
		}
		version := `{"StatusItems":{"device.operating-system.version":"26.1"},"Errors":[]}`
		if err := serveStatus(ctx, t, engine, id, version); err != nil {
			t.Fatal(err)
		}
		read(ctx, t, h, id, "", "", "VirtualMac2,1", "")
		if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"Mac"},"Errors":[]}`); err != nil {
			t.Fatal(err)
		}
		read(ctx, t, h, id, "macos", "Mac", "VirtualMac2,1", "")
		// Reapplication after an intervening report is an accepted fresh event;
		// it is not an immediate replay or a read of retained applied state.
		if err := serveStatus(ctx, t, engine, id, version); err != nil {
			t.Fatal(err)
		}
		read(ctx, t, h, id, "macos", "Mac", "VirtualMac2,1", "26.1")
	})
	t.Run("old-applied-identity-cannot-overwrite-new-command", func(t *testing.T) {
		ctx, h, engine, id := statusEngine(t)
		establishStatusDeviceInformation(ctx, t, h, id, "iPhone16,2", "18.0")
		if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"iPhone","device.model.identifier":"iPhone16,2","device.operating-system.family":"iOS","device.operating-system.version":"18.1"},"Errors":[]}`); err != nil {
			t.Fatal(err)
		}
		establishStatusDeviceInformation(ctx, t, h, id, "iPhone17,1", "18.2")
		if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"18.3"},"Errors":[]}`); err != nil {
			t.Fatal(err)
		}
		read(ctx, t, h, id, "ios", "iPhone", "iPhone17,1", "")
	})
}

func TestDDMUserChannelCannotOverwritePhysicalModelTarget(t *testing.T) {
	t.Parallel()
	ctx, h, engine, deviceID := statusEngine(t)
	userID := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('model-proof-user','declarative-engine')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,supervised,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'declarative-engine:model-proof-user','declarative-engine','model-proof-user','user',true,'topic','magic','aa',true,1)`, userID); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, userID, "status-user-model-proof"); err != nil {
		t.Fatal(err)
	}
	request := Request{EnrolmentID: userID, SignerCertificateDER: declarativeSignerDER, Channel: mdmboundary.EnrolmentChannel{NormalisedID: "declarative-engine:model-proof-user", DeviceChannelID: "declarative-engine", UserChannelID: "model-proof-user", Type: "user"}, Endpoint: endpointStatus, Data: []byte(`{"StatusItems":{"device.model.family":"iPhone","device.model.identifier":"iPhone16,2","device.operating-system.family":"iOS","device.operating-system.version":"18.0","mdm.is-shared-ipad":true},"Errors":[]}`)}
	if _, err := engine.Serve(ctx, request); err != nil {
		t.Fatal(err)
	}
	var p, f string
	var shared, ade bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device.platform,device.model_family,device.shared_ipad,enrolment.ade FROM mdm_devices device JOIN mdm_enrolments enrolment USING(device_channel_id) WHERE enrolment.id=$1`, deviceID).Scan(&p, &f, &shared, &ade); err != nil {
		t.Fatal(err)
	}
	if p != "macos" || f != "Mac" || shared || ade {
		t.Fatalf("user status changed physical target: %s %s shared=%v ade=%v", p, f, shared, ade)
	}
}

func TestFullStatusReportReplacesEveryFact(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"old","server-token":"one","active":true,"valid":"valid"}]}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{}}}},"Errors":[],"FullReport":true}`); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1`, enrolmentID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("facts=%d err=%v", count, err)
	}
	if factValue(ctx, t, harness, enrolmentID, "management.client-capabilities") == "" {
		t.Fatal("capability fact missing")
	}
}
func TestIncrementalStatusReportPatchesOnlyReportedPaths(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	first := `{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"preserved","server-token":"one","active":true,"valid":"valid"}]},"package.list":[{"identifier":"A","version":"1"},{"identifier":"B","version":"1"}]},"Errors":[],"FullReport":true}`
	if err := serveStatus(ctx, t, engine, enrolmentID, first); err != nil {
		t.Fatal(err)
	}
	before := factValue(ctx, t, harness, enrolmentID, "management.declarations")
	arrayBefore := factValue(ctx, t, harness, enrolmentID, "package.list[B]")
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"package.list":[{"identifier":"A","version":"2"}]},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	if got := factValue(ctx, t, harness, enrolmentID, "management.declarations"); got != before {
		t.Fatalf("unmentioned whole fact changed: %s", got)
	}
	if got := factValue(ctx, t, harness, enrolmentID, "package.list[B]"); got != arrayBefore {
		t.Fatalf("unmentioned array item changed: %s", got)
	}
}

func TestIdenticalFullReportAfterADifferentOneIsAppliedAgain(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	reportA := `{"StatusItems":{"management.declarations":{"X":1}},"Errors":[],"FullReport":true}`
	reportB := `{"StatusItems":{"management.declarations":{"X":2}},"Errors":[],"FullReport":true}`
	for _, report := range []string{reportA, reportB, reportA} {
		if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
			t.Fatal(err)
		}
	}
	if got := factValue(ctx, t, harness, enrolmentID, "management.declarations"); got != `{"X": 1}` && got != `{"X":1}` {
		t.Fatalf("final fact=%s", got)
	}
	var reportAID, lastReport, lastApplied uuid.UUID
	var reports int
	var applied, replayed int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND report=$2::jsonb`, enrolmentID, reportA).Scan(&reportAID); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1),last_report_id,last_applied_report_id,applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&reports, &lastReport, &lastApplied, &applied, &replayed); err != nil || reports != 2 || applied != 3 || replayed != 0 || lastReport != reportAID || lastApplied != reportAID {
		t.Fatalf("reports=%d applied=%d replay=%d last=%s applied_report=%s want=%s err=%v", reports, applied, replayed, lastReport, lastApplied, reportAID, err)
	}
}

func TestIdenticalIncrementalPatchAfterADifferentOneIsReapplied(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	seed := `{"StatusItems":{"management.declarations":{"preserved":true},"package.list":[{"identifier":"B","version":"9"}]},"Errors":[],"FullReport":true}`
	patchA := `{"StatusItems":{"package.list":[{"identifier":"A","version":"1"}]},"Errors":[]}`
	patchB := `{"StatusItems":{"package.list":[{"identifier":"A","version":"2"}]},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, enrolmentID, seed); err != nil {
		t.Fatal(err)
	}
	preserved := factValue(ctx, t, harness, enrolmentID, "management.declarations")
	unmentioned := factValue(ctx, t, harness, enrolmentID, "package.list[B]")
	for _, report := range []string{patchA, patchB, patchA} {
		if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
			t.Fatal(err)
		}
		if got := factValue(ctx, t, harness, enrolmentID, "management.declarations"); got != preserved {
			t.Fatalf("unmentioned whole fact changed: %s/%s", got, preserved)
		}
		if got := factValue(ctx, t, harness, enrolmentID, "package.list[B]"); got != unmentioned {
			t.Fatalf("unmentioned array fact changed: %s/%s", got, unmentioned)
		}
	}
	if got := factValue(ctx, t, harness, enrolmentID, "package.list[A]"); !strings.Contains(got, `"version": "1"`) && !strings.Contains(got, `"version":"1"`) {
		t.Fatalf("final patch fact=%s", got)
	}
	var patchRows, reports int
	var applied, replayed int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND report->'StatusItems' ? 'package.list' AND NOT (report ? 'FullReport')),(SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1),applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&patchRows, &reports, &applied, &replayed); err != nil || patchRows != 2 || reports != 3 || applied != 4 || replayed != 0 {
		t.Fatalf("patch_rows=%d reports=%d applied=%d replay=%d err=%v", patchRows, reports, applied, replayed, err)
	}
}

func TestMalformedIncrementalItemPreservesUnmentionedArrayMembers(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"package.list":[{"identifier":"A"},{"identifier":"B"}]},"Errors":[],"FullReport":true}`); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"package.list":{"malformed":true}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND starts_with(path, 'package.list[')`, enrolmentID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("persisted package.list members=%d err=%v", count, err)
	}
}

func TestOversizedIncrementalArrayDropsOnlyThatStatusItem(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	items := make([]string, maxArrayItems+1)
	for index := range items {
		items[index] = fmt.Sprintf(`{"identifier":"item-%d"}`, index)
	}
	report := `{"StatusItems":{"package.list":[` + strings.Join(items, ",") + `],"management.client-capabilities":{"supported-payloads":{"declarations":{}}}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatal(err)
	}
	var packageFacts, capabilityFacts int
	var dropped int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND starts_with(path,'package.list[')),(SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.client-capabilities'),dropped_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&packageFacts, &capabilityFacts, &dropped); err != nil || packageFacts != 0 || capabilityFacts != 1 || dropped != 1 {
		t.Fatalf("package=%d capabilities=%d dropped=%d err=%v", packageFacts, capabilityFacts, dropped, err)
	}
}
func TestRemovalSentinelDeletesExactlyThatArrayItem(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"package.list":[{"identifier":"A"},{"identifier":"B"},{"identifier":"C"}]},"Errors":[],"FullReport":true}`); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"package.list":[{"identifier":"B","_removed":true}]},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"package.list[A]", "package.list[C]"} {
		_ = factValue(ctx, t, harness, enrolmentID, path)
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='package.list[B]'`, enrolmentID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("removed fact count=%d err=%v", count, err)
	}
}

// TestReplayAgainstAPreDeployReportCreatesTheCursorRow proves that a report
// stored before ingestion existed is applied on its first re-arrival.
func TestReplayAgainstAPreDeployReportCreatesTheCursorRow(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.predeploy", Payload: []byte(`{"Echo":"predeploy"}`), EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
		t.Fatal(err)
	}
	var tokenBefore string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&tokenBefore); err != nil {
		t.Fatal(err)
	}
	report := `{"Errors":[],"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}}}`
	canonical, err := canonicalStatusReport([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) SELECT $1,$2,$3::jsonb,sha256(convert_to($3::jsonb::text,'UTF8')),device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device USING(device_channel_id) WHERE enrolment.id=$2`, id, enrolmentID, canonical); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatal(err)
	}
	var cursor, lastApplied uuid.UUID
	var applied, replayed int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_report_id,last_applied_report_id,applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&cursor, &lastApplied, &applied, &replayed); err != nil || cursor != id || lastApplied != id || applied != 1 || replayed != 0 {
		t.Fatalf("cursor=%s last_applied=%s applied=%d replay=%d err=%v", cursor, lastApplied, applied, replayed, err)
	}
	var factReport uuid.UUID
	var capabilities, token, manifest string
	var reports int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT report_id FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.client-capabilities'`, enrolmentID).Scan(&factReport); err != nil || factReport != id {
		t.Fatalf("fact report=%s want=%s err=%v", factReport, id, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT ddm_client_capabilities::text FROM mdm_enrolments WHERE id=$1`, enrolmentID).Scan(&capabilities); err != nil || capabilities == "{}" {
		t.Fatalf("capabilities=%s err=%v", capabilities, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token,manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&token, &manifest); err != nil || token == tokenBefore || !strings.Contains(manifest, "com.example.predeploy") {
		t.Fatalf("token=%q before=%q manifest=%s err=%v", token, tokenBefore, manifest, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1`, enrolmentID).Scan(&reports); err != nil || reports != 1 {
		t.Fatalf("reports=%d err=%v", reports, err)
	}
}
func TestReplayLookupFindsTheRowTheInsertConflictedWith(t *testing.T) {
	t.Parallel()
	ctx, harness, _, enrolmentID := statusEngine(t)
	report := []byte(`{"Errors":[],"StatusItems":{}}`)
	query := mdmdb.New(harness.ApplicationPool())
	id, err := query.InsertMDMDeclarationStatusReport(ctx, mdmdb.InsertMDMDeclarationStatusReportParams{ID: pgconv.ZeroToNullUUID(uuid.New()), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), Report: report})
	if err != nil {
		t.Fatal(err)
	}
	got, err := query.GetMDMDeclarationStatusReportIDByDigest(ctx, mdmdb.GetMDMDeclarationStatusReportIDByDigestParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), Report: []byte(`{ "StatusItems": {}, "Errors": [] }`)})
	if err != nil || got != id {
		t.Fatalf("lookup=%#v insert=%#v err=%v", got, id, err)
	}
	if _, err := query.InsertMDMDeclarationStatusReport(ctx, mdmdb.InsertMDMDeclarationStatusReportParams{ID: pgconv.ZeroToNullUUID(uuid.New()), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), Report: []byte(`{ "StatusItems": {}, "Errors": [] }`)}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("second insert err=%v, want pgx.ErrNoRows", err)
	}
}
func TestStatusLockTimeoutFailsFastRatherThanWaiting(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	conn, err := harness.ApplicationPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.ddm.enrolment-manifest:' || $1::uuid::text,0))`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	err = serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{},"Errors":[]}`)
	elapsed := time.Since(started)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" || elapsed > 3*time.Second {
		t.Fatalf("status err=%v sqlstate=%v elapsed=%s", err, pgErr, elapsed)
	}
}

func TestReplayedStatusCountsOmittedItemsOncePerApplication(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	// Each application omits one unknown path and one invalid known item.
	const report = `{"StatusItems":{"unknown":{"child":"value"},"softwareupdate.beta-enrollment":false},"Errors":[]}`
	const other = `{"StatusItems":{},"Errors":[]}`
	for _, step := range []struct {
		body                     string
		applied, replay, omitted int
	}{
		{report, 1, 0, 1},
		{report, 1, 1, 1},
		{other, 2, 1, 1},
		{report, 3, 1, 2},
	} {
		if err := serveStatus(ctx, t, engine, enrolmentID, step.body); err != nil {
			t.Fatal(err)
		}
		var applied, replay, dropped, unknown int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT applied_tally,replay_tally,dropped_tally,unknown_tally
 FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&applied, &replay, &dropped, &unknown); err != nil {
			t.Fatal(err)
		}
		if applied != step.applied || replay != step.replay || dropped != step.omitted || unknown != step.omitted {
			t.Fatalf("applied=%d replay=%d dropped=%d unknown=%d, want %d %d %d %d", applied, replay, dropped, unknown, step.applied, step.replay, step.omitted, step.omitted)
		}
	}
}

func TestReplayedReportChangesNoFact(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.replayed", Payload: []byte(`{"Echo":"replayed"}`), EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
		t.Fatal(err)
	}
	report := `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}},"management.declarations":{"configurations":[{"identifier":"replayed","server-token":"one","active":true,"valid":"valid"}]}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatal(err)
	}
	var firstReport uuid.UUID
	var firstObserved time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT report_id,observed_at FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrolmentID).Scan(&firstReport, &firstObserved); err != nil {
		t.Fatal(err)
	}
	var tokenBefore string
	var generationBefore int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token,manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&tokenBefore, &generationBefore); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"Errors":[],"StatusItems":{"management.declarations":{"configurations":[{"valid":"valid","active":true,"server-token":"one","identifier":"replayed"}]},"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}}}`); err != nil {
		t.Fatal(err)
	}
	var reportID uuid.UUID
	var observed time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT report_id,observed_at FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrolmentID).Scan(&reportID, &observed); err != nil {
		t.Fatal(err)
	}
	if reportID != firstReport || !observed.Equal(firstObserved) {
		t.Fatalf("replay changed fact report=%s/%s observed=%s/%s", reportID, firstReport, observed, firstObserved)
	}
	var lastReport, lastApplied uuid.UUID
	var applied, replayed int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_report_id,last_applied_report_id,applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&lastReport, &lastApplied, &applied, &replayed); err != nil || lastReport != firstReport || lastApplied != firstReport || applied != 1 || replayed != 1 {
		t.Fatalf("last_report=%s last_applied=%s applied=%d replay=%d err=%v", lastReport, lastApplied, applied, replayed, err)
	}
	var tokenAfter string
	var generationAfter int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token,manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&tokenAfter, &generationAfter); err != nil || tokenAfter != tokenBefore || generationAfter != generationBefore {
		t.Fatalf("manifest changed token=%q/%q generation=%d/%d err=%v", tokenAfter, tokenBefore, generationAfter, generationBefore, err)
	}
	var reports int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1`, enrolmentID).Scan(&reports); err != nil || reports != 1 {
		t.Fatalf("reports=%d err=%v", reports, err)
	}
}

func TestStageShapedCursorAtANeverAppliedReportRecovers(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.stage-shaped", Payload: []byte(`{"Echo":"stage-shaped"}`), EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
		t.Fatal(err)
	}
	var tokenBefore string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&tokenBefore); err != nil {
		t.Fatal(err)
	}
	report := `{"Errors":[],"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}}}`
	canonical, err := canonicalStatusReport([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) SELECT $1,$2,$3::jsonb,sha256(convert_to($3::jsonb::text,'UTF8')),device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device USING(device_channel_id) WHERE enrolment.id=$2`, id, enrolmentID, canonical); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_ingest (enrolment_id,last_report_id,last_report_at,applied_tally,replay_tally,last_applied_report_id) VALUES ($1,$2,clock_timestamp(),0,1,NULL)`, enrolmentID, id); err != nil {
		t.Fatal(err)
	}
	commandsBefore, queuedBefore, receiptsBefore, auditsBefore := statusIngestionSideEffectCounts(ctx, t, harness)
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatal(err)
	}
	var lastApplied uuid.UUID
	var applied, replayed int64
	var capabilitiesObserved *time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_applied_report_id,applied_tally,replay_tally,capabilities_observed_at FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&lastApplied, &applied, &replayed, &capabilitiesObserved); err != nil || lastApplied != id || applied != 1 || replayed != 1 || capabilitiesObserved == nil {
		t.Fatalf("last_applied=%s applied=%d replay=%d capabilities_observed=%v err=%v", lastApplied, applied, replayed, capabilitiesObserved, err)
	}
	var capabilities, token, manifest string
	var reports int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT ddm_client_capabilities::text FROM mdm_enrolments WHERE id=$1`, enrolmentID).Scan(&capabilities); err != nil || capabilities == "{}" {
		t.Fatalf("capabilities=%s err=%v", capabilities, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token,manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&token, &manifest); err != nil || token == tokenBefore || !strings.Contains(manifest, "com.example.stage-shaped") {
		t.Fatalf("token=%q before=%q manifest=%s err=%v", token, tokenBefore, manifest, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1`, enrolmentID).Scan(&reports); err != nil || reports != 1 {
		t.Fatalf("reports=%d err=%v", reports, err)
	}
	commandsAfter, queuedAfter, receiptsAfter, auditsAfter := statusIngestionSideEffectCounts(ctx, t, harness)
	if commandsAfter != commandsBefore || queuedAfter != queuedBefore || receiptsAfter != receiptsBefore || auditsAfter != auditsBefore {
		t.Fatalf("status recovery side effects commands=%d/%d queue=%d/%d receipts=%d/%d audits=%d/%d", commandsAfter, commandsBefore, queuedAfter, queuedBefore, receiptsAfter, receiptsBefore, auditsAfter, auditsBefore)
	}
}

func TestReProjectingAnAlreadyCurrentReportRecomputesNothing(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.current", Payload: []byte(`{"Echo":"current"}`), EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
		t.Fatal(err)
	}
	report := `{"Errors":[],"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}}}`
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatal(err)
	}
	var value, capabilities, tokenBefore string
	var reportID uuid.UUID
	var generationBefore int64
	var observedBefore time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT value::text,report_id FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.client-capabilities'`, enrolmentID).Scan(&value, &reportID); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT ddm_client_capabilities::text FROM mdm_enrolments WHERE id=$1`, enrolmentID).Scan(&capabilities); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token,manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&tokenBefore, &generationBefore); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT capabilities_observed_at FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&observedBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_declaration_status_ingest SET last_applied_report_id=NULL WHERE enrolment_id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatal(err)
	}
	var valueAfter, capabilitiesAfter, tokenAfter string
	var reportAfter uuid.UUID
	var generationAfter int64
	var observedAfter time.Time
	var lastApplied uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT value::text,report_id FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.client-capabilities'`, enrolmentID).Scan(&valueAfter, &reportAfter); err != nil || valueAfter != value || reportAfter != reportID {
		t.Fatalf("fact changed value=%s/%s report=%s/%s err=%v", valueAfter, value, reportAfter, reportID, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT ddm_client_capabilities::text FROM mdm_enrolments WHERE id=$1`, enrolmentID).Scan(&capabilitiesAfter); err != nil || capabilitiesAfter != capabilities {
		t.Fatalf("capabilities=%s/%s err=%v", capabilitiesAfter, capabilities, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token,manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&tokenAfter, &generationAfter); err != nil || tokenAfter != tokenBefore || generationAfter != generationBefore {
		t.Fatalf("manifest changed token=%q/%q generation=%d/%d err=%v", tokenAfter, tokenBefore, generationAfter, generationBefore, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT capabilities_observed_at,last_applied_report_id FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&observedAfter, &lastApplied); err != nil || !observedAfter.After(observedBefore) || lastApplied != reportID {
		t.Fatalf("observed=%s/%s last_applied=%s/%s err=%v", observedAfter, observedBefore, lastApplied, reportID, err)
	}
}

func TestAlternatingCapabilityReportsRecomputeOncePerArrivalAndAddNoReportRows(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.alternating.activation", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.alternating.configuration", Payload: []byte(`{"Echo":"alternating"}`), EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
		t.Fatal(err)
	}
	var generation int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	reports := []struct {
		body string
		want string
	}{
		{`{"Errors":[],"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}}}`, "com.example.alternating.activation"},
		{`{"Errors":[],"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}}}`, "com.example.alternating.configuration"},
		{`{"Errors":[],"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}}}`, "com.example.alternating.activation"},
		{`{"Errors":[],"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}}}`, "com.example.alternating.configuration"},
	}
	for _, report := range reports {
		if err := serveStatus(ctx, t, engine, enrolmentID, report.body); err != nil {
			t.Fatal(err)
		}
		var next int64
		var manifest string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_generation,manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&next, &manifest); err != nil || next != generation+1 || !strings.Contains(manifest, report.want) {
			t.Fatalf("generation=%d want=%d manifest=%s err=%v", next, generation+1, manifest, err)
		}
		generation = next
	}
	var reportRows int
	var applied, replayed int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1),applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&reportRows, &applied, &replayed); err != nil || reportRows != 2 || applied != 4 || replayed != 0 {
		t.Fatalf("reports=%d applied=%d replay=%d err=%v", reportRows, applied, replayed, err)
	}
}
func TestCapabilitiesUpdateIsDrivenByPostgresNotByByteEquality(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.capability-change", Payload: []byte(`{"Echo":"value"}`), EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
		t.Fatal(err)
	}
	first := `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, enrolmentID, first); err != nil {
		t.Fatal(err)
	}
	var before int64
	var tokenBefore, manifestBefore string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_generation,declarations_token,manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&before, &tokenBefore, &manifestBefore); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(manifestBefore, "com.example.capability-change") {
		t.Fatalf("capability arrival withheld assigned declaration: %s", manifestBefore)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{ "Errors": [], "StatusItems": { "management.client-capabilities": { "supported-payloads": { "declarations": { "configurations": [ "com.apple.configuration.management.test" ] } } } } }`); err != nil {
		t.Fatal(err)
	}
	var after int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&after); err != nil || after != before {
		t.Fatalf("same capabilities generation=%d want=%d err=%v", after, before, err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":[]}}}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	var tokenAfter, manifestAfter string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_generation,declarations_token,manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&after, &tokenAfter, &manifestAfter); err != nil || after != before+1 {
		t.Fatalf("changed capabilities generation=%d want=%d err=%v", after, before+1, err)
	}
	if tokenAfter == tokenBefore || strings.Contains(manifestAfter, "com.example.capability-change") {
		t.Fatalf("class removal did not shrink manifest/token before=%q/%s after=%q/%s", tokenBefore, manifestBefore, tokenAfter, manifestAfter)
	}
}

func TestStatusDeadlockVictimRetriesWholeProjectionWithoutDuplicateEffect(t *testing.T) {
	t.Parallel()
	ctx, h, engine, e := statusEngine(t)
	// A sequence survives rollback: the first ingest attempt is a forced 40P01
	// victim after the report and facts have been written, and the next attempt
	// succeeds on the same authenticated status request.
	if _, err := h.MigrationPool().Exec(ctx, `CREATE SEQUENCE test_status_deadlock_attempt;
 CREATE FUNCTION test_status_deadlock_victim() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
 BEGIN
   IF nextval('test_status_deadlock_attempt')=1 THEN
     RAISE EXCEPTION 'forced status victim' USING ERRCODE='40P01';
   END IF;
   RETURN NEW;
 END $$;
 CREATE TRIGGER test_status_deadlock BEFORE INSERT OR UPDATE ON mdm_declaration_status_ingest
 FOR EACH ROW EXECUTE FUNCTION test_status_deadlock_victim()`); err != nil {
		t.Fatal(err)
	}
	observed := 0
	engine.WithProfileStatusObserver(func(_ context.Context, _ pgx.Tx, _ *mdmboundary.TargetMutationScope, _ uuid.UUID, _ StatusProjection) error {
		observed++
		return nil
	})
	report := `{"StatusItems":{"package.list":[{"identifier":"forced-deadlock"}]},"Errors":[],"FullReport":true}`
	if err := serveStatus(ctx, t, engine, e, report); err != nil {
		t.Fatalf("40P01 status victim not retried: %v", err)
	}
	var attempts, reports, facts, applied, replay int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT last_value FROM test_status_deadlock_attempt`).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1),(SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1),applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, e).Scan(&reports, &facts, &applied, &replay); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || reports != 1 || facts != 1 || applied != 1 || replay != 0 || observed != 1 {
		t.Fatalf("deadlock retry attempts=%d reports=%d facts=%d applied=%d replay=%d observer=%d", attempts, reports, facts, applied, replay, observed)
	}
}

func TestConcurrentStatusReportsSerializeUnderTheEnrolmentLock(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, report := range []string{
		`{"StatusItems":{"management.declarations":{"configurations":[]}},"Errors":[]}`,
		`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":[]}}}},"Errors":[]}`,
	} {
		go func(report string) {
			<-start
			errs <- serveStatus(ctx, t, engine, enrolmentID, report)
		}(report)
	}
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent status: %v", err)
		}
	}
	var reports, facts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1),(SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1)`, enrolmentID).Scan(&reports, &facts); err != nil || reports != 2 || facts != 2 {
		t.Fatalf("reports=%d facts=%d err=%v", reports, facts, err)
	}
}

func TestStatusIngestionEnqueuesNoCommandAndWritesNoReceipt(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	for _, table := range []string{"mdm_commands", "mdm_declaration_operator_receipts", "audit_events"} {
		var count int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("before %s count=%d err=%v", table, count, err)
		}
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"mdm_commands", "mdm_declaration_operator_receipts", "audit_events"} {
		var count int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("after %s count=%d err=%v", table, count, err)
		}
	}
}

func TestRecomputeFailureKeepsTheReportFactsAndCursor(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	capabilities := []byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}`)
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"management.client-capabilities":`+string(capabilities)+`},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	var capabilitySeed uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT report_id FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.client-capabilities'`, enrolmentID).Scan(&capabilitySeed); err != nil {
		t.Fatal(err)
	}
	assertCapabilityReport(ctx, t, harness, enrolmentID, capabilitySeed)
	declarationID, err := engine.Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.savepoint", Payload: []byte(`{"Echo":"value"}`), EnrolmentIDs: []uuid.UUID{enrolmentID}})
	if err != nil {
		t.Fatal(err)
	}
	var before string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(before, "com.example.savepoint") {
		t.Fatal("rollback fixture must begin with an admitted declaration")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='not-a-version' WHERE device_channel_id='declarative-engine'`); err != nil {
		t.Fatal(err)
	}
	report := `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":[]}}}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatalf("status must commit after recompute failure: %v", err)
	}
	var after string
	var failed *time.Time
	var facts, reports int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&after); err != nil || after != before {
		t.Fatalf("manifest after=%s before=%s err=%v", after, before, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_recompute_failed_at FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&failed); err != nil || failed == nil {
		t.Fatalf("failed_at=%v err=%v", failed, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND report_id<>$2`, enrolmentID, capabilitySeed).Scan(&facts); err != nil || facts != 1 {
		t.Fatalf("facts=%d err=%v", facts, err)
	}
	// One accepted advertisement seeded the rollback precondition above; the
	// failed recomputation must still commit exactly one additional report.
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND id<>$2`, enrolmentID, capabilitySeed).Scan(&reports); err != nil || reports != 1 {
		t.Fatalf("reports=%d err=%v", reports, err)
	}
	firstFailure := *failed
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"Errors":[],"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":[]}}},"package.list":[{"identifier":"second-report"}]}}`); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_recompute_failed_at FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&failed); err != nil || failed == nil || !failed.Equal(firstFailure) {
		t.Fatalf("second identical capability report changed failed_at: first=%s second=%v err=%v", firstFailure, failed, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND id<>$2`, enrolmentID, capabilitySeed).Scan(&reports); err != nil || reports != 2 {
		t.Fatalf("reports after semantic replay=%d err=%v", reports, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='26.0' WHERE device_channel_id='declarative-engine'`); err != nil {
		t.Fatal(err)
	}
	if err := engine.Unassign(ctx, declarationID, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_recompute_failed_at FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&failed); err != nil || failed != nil {
		t.Fatalf("successful operator recompute did not clear failed_at: %v err=%v", failed, err)
	}
}

func TestOversizedReportIsRefusedAndPersistsNothing(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	report := `{"StatusItems":{"management.declarations":"` + strings.Repeat("x", maxReportBytes) + `"},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err == nil {
		t.Fatal("oversized report accepted")
	}
	for _, table := range []string{"mdm_declaration_status_reports", "mdm_declaration_status_facts"} {
		var count int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE enrolment_id=$1`, enrolmentID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s=%d err=%v", table, count, err)
		}
	}
}
func TestOversizedSingleFactIsDroppedAndDeletedNotLeftStale(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"management.declarations":{"configurations":[]}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	report := `{"StatusItems":{"management.declarations":"` + strings.Repeat("x", maxFactValueBytes) + `"},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
		t.Fatal(err)
	}
	var facts int
	var dropped int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_facts WHERE enrolment_id=$1),dropped_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolmentID).Scan(&facts, &dropped); err != nil || facts != 0 || dropped != 1 {
		t.Fatalf("facts=%d dropped=%d err=%v", facts, dropped, err)
	}
}
